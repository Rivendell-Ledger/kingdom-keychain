"""
Kingdom Keychain - Items Router (Multi-User)
Full encryption, user-isolated vaults, and selective item sharing.

IMPORTANT: Static routes (e.g., /shared-with-me, /shared-by-me, /delete-batch) must be
defined BEFORE dynamic /{item_id} routes to avoid path parameter conflicts.
"""
from fastapi import APIRouter, HTTPException, Depends
from typing import List, Optional
from datetime import datetime
import json
import base64

from app.models import ItemCreate, ItemUpdate, ItemResponse, generate_id
from app.models import ShareItemRequest, SharedItemResponse, SharedWithMeResponse
from app.database import get_db_connection
from app.routers.auth import get_current_session
from app.crypto import (
    generate_item_key,
    wrap_item_key,
    unwrap_item_key,
    encrypt_item_data,
    decrypt_item_data,
    decrypt_with_server_key,
    rewrap_item_key_for_recipient,
)

from pydantic import BaseModel


class BatchDeleteRequest(BaseModel):
    ids: list[str]


router = APIRouter(prefix="/items", tags=["Items"])


# ============================================================
# MY KEYCHAIN — owner's own items
# ============================================================

@router.get("/", response_model=List[ItemResponse])
async def list_items(
    folder_id: Optional[str] = None,
    search: Optional[str] = None,
    session: dict = Depends(get_current_session)
):
    """List item metadata for the current user's vault (no sensitive data)."""
    user_id = session["user_id"]
    conn = get_db_connection()
    cursor = conn.cursor()

    query = """
        SELECT id, user_id, type, name, folder_id, favorite, created_at, updated_at
        FROM items
        WHERE user_id = ? AND deleted_at IS NULL
    """
    params = [user_id]

    if folder_id:
        query += " AND folder_id = ?"
        params.append(folder_id)

    if search:
        query += " AND name LIKE ?"
        params.append(f"%{search}%")

    query += " ORDER BY favorite DESC, name ASC"

    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()

    return [dict(row) for row in rows]


@router.post("/", response_model=ItemResponse)
async def create_item(
    item: ItemCreate,
    master_password: str,
    session: dict = Depends(get_current_session)
):
    """Create a new encrypted item owned by the current user."""
    user_id = session["user_id"]
    master_key_b64 = session.get("master_key_b64")
    if not master_key_b64:
        raise HTTPException(status_code=401, detail="Session has no cached key — please log in again")
    master_key = base64.b64decode(master_key_b64)

    item_key = generate_item_key()
    wrapped_key = wrap_item_key(item_key, master_key)

    # Build sensitive data payload
    sensitive_payload = {
        "username": getattr(item, "username", None),
        "password": getattr(item, "password", None),
        "url": getattr(item, "url", None),
        "totp_secret": getattr(item, "totp_secret", None),
        "card_number": getattr(item, "card_number", None),
        "card_expiry": getattr(item, "card_expiry", None),
        "card_cvv": getattr(item, "card_cvv", None),
        "ssh_private_key": getattr(item, "ssh_private_key", None),
        "ssh_public_key": getattr(item, "ssh_public_key", None),
        "identity_data": getattr(item, "identity_data", None),
    }

    encrypted_payload = encrypt_item_data(json.dumps(sensitive_payload), item_key)

    conn = get_db_connection()
    cursor = conn.cursor()

    item_id = generate_id()

    cursor.execute("""
        INSERT INTO items (id, user_id, type, name, folder_id, favorite, notes, custom_fields, encrypted_payload, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
    """, (
        item_id,
        user_id,
        item.type,
        item.name,
        item.folder_id,
        int(item.favorite),
        item.notes,
        json.dumps([f.dict() for f in item.custom_fields]) if item.custom_fields else None,
        encrypted_payload
    ))

    cursor.execute(
        "INSERT INTO item_keys (item_id, encrypted_key) VALUES (?, ?)",
        (item_id, wrapped_key)
    )

    conn.commit()
    conn.close()

    return {
        "id": item_id,
        "user_id": user_id,
        "type": item.type,
        "name": item.name,
        "folder_id": item.folder_id,
        "favorite": item.favorite,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow()
    }


# ============================================================
# STATIC ROUTES (must be before /{item_id} to avoid conflicts)
# ============================================================

@router.get("/shared-with-me", response_model=List[dict])
async def shared_with_me(session: dict = Depends(get_current_session)):
    """List items shared with the current user."""
    user_id = session["user_id"]
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            si.item_id,
            i.name AS item_name,
            i.type AS item_type,
            si.owner_user_id,
            u.username AS owner_display_name,
            si.permissions,
            si.re_wrapped_key,
            si.created_at AS shared_at
        FROM shared_items si
        JOIN items i ON si.item_id = i.id AND i.deleted_at IS NULL
        JOIN users u ON si.owner_user_id = u.id
        WHERE si.recipient_user_id = ?
        ORDER BY si.created_at DESC
    """, (user_id,))

    rows = cursor.fetchall()
    conn.close()

    return [dict(r) for r in rows]


@router.get("/shared-by-me", response_model=List[dict])
async def shared_by_me(session: dict = Depends(get_current_session)):
    """List items the current user has shared with others (grouped by item)."""
    user_id = session["user_id"]
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            si.item_id,
            i.name AS item_name,
            i.type AS item_type,
            si.recipient_user_id,
            u.username AS recipient_display_name,
            u.username AS recipient_username,
            si.permissions,
            si.created_at AS shared_at
        FROM shared_items si
        JOIN items i ON si.item_id = i.id AND i.deleted_at IS NULL
        JOIN users u ON si.recipient_user_id = u.id
        WHERE si.owner_user_id = ?
        ORDER BY i.name ASC, si.created_at DESC
    """, (user_id,))

    rows = cursor.fetchall()
    conn.close()

    # Group one entry per item with recipient list
    by_item = {}
    for r in rows:
        row = dict(r)
        item_id = row["item_id"]
        if item_id not in by_item:
            by_item[item_id] = {
                "item_id": item_id,
                "item_name": row["item_name"],
                "item_type": row["item_type"],
                "recipients": [],
                "recipient_count": 0,
                "shared_at": row["shared_at"],
            }
        by_item[item_id]["recipients"].append({
            "recipient_user_id": row["recipient_user_id"],
            "display_name": row["recipient_display_name"],
            "username": row["recipient_username"],
            "permissions": row["permissions"],
            "shared_at": row["shared_at"],
        })
        by_item[item_id]["recipient_count"] = len(by_item[item_id]["recipients"])
        # Keep earliest shared_at as the item's first-share timestamp
        if row["shared_at"] and (
            not by_item[item_id]["shared_at"]
            or str(row["shared_at"]) < str(by_item[item_id]["shared_at"])
        ):
            by_item[item_id]["shared_at"] = row["shared_at"]

    return list(by_item.values())


@router.post("/delete-batch")
async def delete_items_batch(
    request: BatchDeleteRequest,
    session: dict = Depends(get_current_session)
):
    """Soft delete multiple items at once (owner only)."""
    if not request.ids:
        raise HTTPException(status_code=400, detail="No item IDs provided")
    user_id = session["user_id"]
    conn = get_db_connection()
    cursor = conn.cursor()

    # Only delete items owned by this user
    placeholders = ",".join("?" for _ in request.ids)
    cursor.execute(
        f"UPDATE items SET deleted_at = CURRENT_TIMESTAMP WHERE id IN ({placeholders}) AND user_id = ?",
        request.ids + [user_id]
    )
    deleted = cursor.rowcount
    # Clean up shared references for deleted items
    cursor.execute(
        f"DELETE FROM shared_items WHERE item_id IN ({placeholders})",
        request.ids
    )
    conn.commit()
    conn.close()
    return {"message": f"{deleted} item(s) deleted", "deleted": deleted}


# ============================================================
# ITEM CRUD (dynamic /{item_id} routes — defined AFTER static routes)
# ============================================================

@router.get("/{item_id}")
async def get_item(
    item_id: str,
    session: dict = Depends(get_current_session)
):
    """Get an item with decrypted sensitive data.
    Works for the owner and for anyone the item is shared with (view/edit permissions)."""
    user_id = session["user_id"]
    master_key_b64 = session.get("master_key_b64")
    if not master_key_b64:
        raise HTTPException(status_code=401, detail="Session has no cached key — please log in again")
    master_key = base64.b64decode(master_key_b64)

    conn = get_db_connection()
    cursor = conn.cursor()

    # Try as owner
    cursor.execute("""
        SELECT i.*, ik.encrypted_key
        FROM items i
        LEFT JOIN item_keys ik ON i.id = ik.item_id
        WHERE i.id = ? AND i.deleted_at IS NULL
    """, (item_id,))

    row = cursor.fetchone()

    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Item not found")

    item_data = dict(row)
    is_owner = item_data["user_id"] == user_id
    permission = "owner"

    # If not owner, check shared access
    encrypted_key_to_use = item_data.get("encrypted_key")
    if not is_owner:
        cursor.execute("""
            SELECT re_wrapped_key, permissions FROM shared_items
            WHERE item_id = ? AND recipient_user_id = ?
        """, (item_id, user_id))
        share_row = cursor.fetchone()
        if not share_row:
            conn.close()
            raise HTTPException(status_code=403, detail="This item is not shared with you")
        encrypted_key_to_use = share_row[0]
        permission = share_row[1]

    conn.close()

    # Build result metadata
    result = {
        "id": item_data["id"],
        "user_id": item_data["user_id"],
        "type": item_data["type"],
        "name": item_data["name"],
        "folder_id": item_data["folder_id"],
        "favorite": bool(item_data["favorite"]),
        "notes": item_data["notes"],
        "custom_fields": json.loads(item_data["custom_fields"]) if item_data["custom_fields"] else [],
        "created_at": item_data["created_at"],
        "updated_at": item_data["updated_at"],
        "permission": permission,
    }

    # Add owner display name for shared items
    if not is_owner:
        conn2 = get_db_connection()
        cursor2 = conn2.cursor()
        cursor2.execute("""
            SELECT username FROM users WHERE id = ?
        """, (item_data["user_id"],))
        owner_name_row = cursor2.fetchone()
        conn2.close()
        result["shared_by_user_id"] = item_data["user_id"]
        result["shared_by_display_name"] = owner_name_row[0] if owner_name_row else None

    # Decrypt using the appropriate key (owner's or re-wrapped)
    if item_data.get("encrypted_payload") and encrypted_key_to_use:
        try:
            item_key = unwrap_item_key(encrypted_key_to_use, master_key)
            decrypted_payload = decrypt_item_data(item_data["encrypted_payload"], item_key)
            result["data"] = json.loads(decrypted_payload)
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Decryption failed: {str(e)}")

    return result


@router.delete("/{item_id}")
async def delete_item(item_id: str, session: dict = Depends(get_current_session)):
    """Soft delete an item (owner only)."""
    user_id = session["user_id"]
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT user_id FROM items WHERE id = ? AND deleted_at IS NULL",
        (item_id,),
    )
    row = cursor.fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Item not found")
    if row[0] != user_id:
        conn.close()
        raise HTTPException(status_code=403, detail="Only the owner can delete this item")

    cursor.execute(
        "UPDATE items SET deleted_at = CURRENT_TIMESTAMP WHERE id = ?",
        (item_id,),
    )
    # Also clean up shared references
    cursor.execute("DELETE FROM shared_items WHERE item_id = ?", (item_id,))
    conn.commit()
    conn.close()
    return {"message": "Item deleted"}


@router.put("/{item_id}")
async def update_item(
    item_id: str,
    item: ItemUpdate,
    session: dict = Depends(get_current_session),
):
    """Update an existing item (owner only). Re-encrypts the payload.
    Uses the cached master key from the session (simple editing, no extra password).
    """
    user_id = session["user_id"]
    master_key_b64 = session.get("master_key_b64")
    if not master_key_b64:
        raise HTTPException(status_code=401, detail="Session has no cached key — please log in again")
    master_key = base64.b64decode(master_key_b64)

    conn = get_db_connection()
    cursor = conn.cursor()

    # Verify ownership and get existing item
    cursor.execute("""
        SELECT i.*, ik.encrypted_key
        FROM items i
        LEFT JOIN item_keys ik ON i.id = ik.item_id
        WHERE i.id = ? AND i.user_id = ? AND i.deleted_at IS NULL
    """, (item_id, user_id))
    row = cursor.fetchone()

    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Item not found or you don't own it")

    # Get existing data to merge with updates
    existing_encrypted = row["encrypted_payload"]
    item_key_wrapped = row["encrypted_key"]

    # Unwrap the item key
    item_key = unwrap_item_key(item_key_wrapped, master_key)

    # Decrypt existing payload (if any)
    existing_data = {}
    if existing_encrypted:
        try:
            decrypted = decrypt_item_data(existing_encrypted, item_key)
            existing_data = json.loads(decrypted)
        except Exception:
            existing_data = {}

    # Build new sensitive payload from update (only include fields that were provided)
    new_data = {**existing_data}  # Start with existing

    # Update name if provided
    if item.name is not None:
        cursor.execute("UPDATE items SET name = ? WHERE id = ?", (item.name, item_id))

    # Update folder/favorite/notes if provided
    if item.folder_id is not None:
        cursor.execute("UPDATE items SET folder_id = ? WHERE id = ?", (item.folder_id, item_id))
    if item.favorite is not None:
        cursor.execute("UPDATE items SET favorite = ? WHERE id = ?", (1 if item.favorite else 0, item_id))
    if item.notes is not None:
        cursor.execute("UPDATE items SET notes = ? WHERE id = ?", (item.notes, item_id))

    # Update type-specific fields
    if item.username is not None:
        new_data["username"] = item.username
    if item.password is not None:
        new_data["password"] = item.password
    if item.url is not None:
        new_data["url"] = item.url
    if item.totp_secret is not None:
        new_data["totp_secret"] = item.totp_secret
    if item.card_number is not None:
        new_data["card_number"] = item.card_number
    if item.card_expiry is not None:
        new_data["card_expiry"] = item.card_expiry
    if item.card_cvv is not None:
        new_data["card_cvv"] = item.card_cvv
    if item.ssh_private_key is not None:
        new_data["ssh_private_key"] = item.ssh_private_key
    if item.ssh_public_key is not None:
        new_data["ssh_public_key"] = item.ssh_public_key
    # Always put notes into the encrypted payload for every item type
    if item.notes is not None:
        new_data["notes"] = item.notes

    # Re-encrypt the payload
    updated_payload = json.dumps(new_data)
    encrypted_payload = encrypt_item_data(updated_payload, item_key)

    cursor.execute("""
        UPDATE items 
        SET encrypted_payload = ?, updated_at = CURRENT_TIMESTAMP 
        WHERE id = ?
    """, (encrypted_payload, item_id))

    conn.commit()
    conn.close()

    return {"message": "Item updated successfully"}


# ============================================================
# SHARING (static sub-routes under item scope)
# ============================================================

@router.post("/{item_id}/share")
async def share_item(
    item_id: str,
    request: ShareItemRequest,
    session: dict = Depends(get_current_session)
):
    """
    Share an item with another user.
    Server re-wraps the item key with the recipient's master key (stored encrypted at rest).
    """
    user_id = session["user_id"]
    master_key_b64 = session.get("master_key_b64")
    if not master_key_b64:
        raise HTTPException(status_code=401, detail="Session has no cached key — please log in again")
    master_key = base64.b64decode(master_key_b64)

    conn = get_db_connection()
    cursor = conn.cursor()

    # Verify ownership
    cursor.execute(
        "SELECT encrypted_key FROM items i JOIN item_keys ik ON i.id = ik.item_id WHERE i.id = ? AND i.user_id = ? AND i.deleted_at IS NULL",
        (item_id, user_id)
    )
    row = cursor.fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Item not found or you don't own it")

    wrapped_key = row[0]

    # Find recipient
    cursor.execute(
        "SELECT id, encrypted_master_key FROM users WHERE username = ?",
        (request.recipient_username,)
    )
    recipient = cursor.fetchone()
    if not recipient:
        conn.close()
        raise HTTPException(status_code=404, detail=f"User '{request.recipient_username}' not found")

    recipient_id, recipient_encrypted_master_key = recipient

    # Can't share with yourself
    if recipient_id == user_id:
        conn.close()
        raise HTTPException(status_code=400, detail="Cannot share an item with yourself")

    # Check if already shared
    cursor.execute(
        "SELECT id FROM shared_items WHERE item_id = ? AND recipient_user_id = ?",
        (item_id, recipient_id)
    )
    if cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=400, detail="Item is already shared with this user")

    # Re-wrap the item key for the recipient
    item_key = unwrap_item_key(wrapped_key, master_key)
    recipient_master_key = decrypt_with_server_key(recipient_encrypted_master_key)
    re_wrapped = rewrap_item_key_for_recipient(item_key, recipient_master_key)

    cursor.execute("""
        INSERT INTO shared_items (item_id, owner_user_id, recipient_user_id, re_wrapped_key, permissions, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
    """, (item_id, user_id, recipient_id, re_wrapped, request.permissions))

    conn.commit()
    conn.close()

    return {"message": "Item shared successfully", "recipient_username": request.recipient_username}


@router.put("/{item_id}/share/{recipient_user_id}")
async def update_share_permissions(
    item_id: str,
    recipient_user_id: str,
    body: ShareItemRequest,
    session: dict = Depends(get_current_session)
):
    """Update sharing permissions for an existing share."""
    user_id = session["user_id"]

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        UPDATE shared_items SET permissions = ?, updated_at = CURRENT_TIMESTAMP
        WHERE item_id = ? AND owner_user_id = ? AND recipient_user_id = ?
    """, (body.permissions, item_id, user_id, recipient_user_id))

    if cursor.rowcount == 0:
        conn.close()
        raise HTTPException(status_code=404, detail="Share not found")

    conn.commit()
    conn.close()
    return {"message": "Permissions updated"}


@router.delete("/{item_id}/share/{recipient_user_id}")
async def revoke_share(
    item_id: str,
    recipient_user_id: str,
    session: dict = Depends(get_current_session)
):
    """Revoke sharing access for a specific user."""
    user_id = session["user_id"]
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        DELETE FROM shared_items
        WHERE item_id = ? AND owner_user_id = ? AND recipient_user_id = ?
    """, (item_id, user_id, recipient_user_id))

    if cursor.rowcount == 0:
        conn.close()
        raise HTTPException(status_code=404, detail="Share not found")

    conn.commit()
    conn.close()
    return {"message": "Share revoked"}


@router.get("/{item_id}/shares", response_model=List[dict])
async def list_shares(
    item_id: str,
    session: dict = Depends(get_current_session)
):
    """List all users this item is shared with (owner only)."""
    user_id = session["user_id"]
    conn = get_db_connection()
    cursor = conn.cursor()

    # Verify ownership
    cursor.execute(
        "SELECT id FROM items WHERE id = ? AND user_id = ? AND deleted_at IS NULL",
        (item_id, user_id)
    )
    if not cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=404, detail="Item not found or you don't own it")

    cursor.execute("""
        SELECT
            si.recipient_user_id,
            u.username AS display_name,
            u.username,
            si.permissions,
            si.created_at AS shared_at
        FROM shared_items si
        JOIN users u ON si.recipient_user_id = u.id
        WHERE si.item_id = ?
        ORDER BY si.created_at DESC
    """, (item_id,))

    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]