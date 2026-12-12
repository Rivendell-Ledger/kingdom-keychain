"""
Kingdom Keychain - Authentication Router (Multi-User)
Handles master password login, registration, session creation, hint retrieval, and user listing.
"""
from fastapi import APIRouter, HTTPException, Request, Depends
from pydantic import BaseModel
from typing import Optional, List
import secrets
import time
import base64

from app.crypto import (
    hash_master_password,
    verify_master_password,
    derive_master_key,
    encrypt_with_server_key,
    decrypt_with_server_key,
    wrap_item_key,
    unwrap_item_key,
)
from app.database import get_db_connection
from app.models import generate_id

router = APIRouter(prefix="/auth", tags=["Authentication"])

# In-memory session store
SESSIONS = {}
SESSION_TTL_MINUTES = 30


class RegisterRequest(BaseModel):
    username: str
    master_password: str
    master_password_hint: Optional[str] = None


class LoginRequest(BaseModel):
    username: str
    master_password: str


class LoginResponse(BaseModel):
    session_token: str
    user_id: str
    username: str
    expires_in_minutes: int
    master_password_hint: Optional[str] = None


class HintRequest(BaseModel):
    username: str


class HintResponse(BaseModel):
    hint: Optional[str] = None


class UserInfo(BaseModel):
    id: str
    username: str


def get_current_user(request: Request):
    """Dependency to extract and validate the current session."""
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")

    token = auth_header.split(" ")[1]
    session = SESSIONS.get(token)

    if not session:
        raise HTTPException(status_code=401, detail="Invalid or expired session")

    if time.time() - session["last_seen"] > (SESSION_TTL_MINUTES * 60):
        SESSIONS.pop(token, None)
        raise HTTPException(status_code=401, detail="Session expired")

    session["last_seen"] = time.time()
    return session["user_id"]


def get_current_session(request: Request):
    """Dependency to return the full session (includes cached master key)."""
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")

    token = auth_header.split(" ")[1]
    session = SESSIONS.get(token)

    if not session:
        raise HTTPException(status_code=401, detail="Invalid or expired session")

    if time.time() - session["last_seen"] > (SESSION_TTL_MINUTES * 60):
        SESSIONS.pop(token, None)
        raise HTTPException(status_code=401, detail="Session expired")

    session["last_seen"] = time.time()
    return session


@router.post("/register")
async def register(request: RegisterRequest):
    """Register a new user. Multi-user: anyone on the tailnet can self-register."""
    conn = get_db_connection()
    cursor = conn.cursor()

    # Check for duplicate username
    cursor.execute("SELECT id FROM users WHERE username = ?", (request.username,))
    if cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=400, detail="Username already taken")

    user_id = generate_id()
    password_hash = hash_master_password(request.master_password)

    # Derive master encryption key and store it encrypted with server key for sharing
    salt = password_hash.split("$")[-1][:16].encode()
    master_key = derive_master_key(request.master_password, salt)
    encrypted_master_key = encrypt_with_server_key(master_key)

    cursor.execute("""\n        INSERT INTO users (id, username, master_key_hash, encrypted_master_key, master_password_hint, created_at, updated_at)\n        VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)\n    """, (user_id, request.username, password_hash, encrypted_master_key, request.master_password_hint))

    conn.commit()
    conn.close()

    return {"message": "User created successfully", "user_id": user_id, "username": request.username}


@router.post("/login", response_model=LoginResponse)
async def login(request: LoginRequest):
    """Master password login. Returns a session token with cached master key."""
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT id, master_key_hash, master_password_hint FROM users WHERE username = ?",
        (request.username,)
    )
    user = cursor.fetchone()
    conn.close()

    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password")

    user_id, stored_hash, hint = user

    if not verify_master_password(stored_hash, request.master_password):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    # Derive the master encryption key during login and cache it in the session
    salt = stored_hash.split("$")[-1][:16].encode()
    master_key = derive_master_key(request.master_password, salt)
    encoded_key = base64.b64encode(master_key).decode()

    # Also update the encrypted_master_key in DB so sharing works even if user
    # registered before the encrypted_master_key was introduced
    conn2 = get_db_connection()
    encrypted_master_key = encrypt_with_server_key(master_key)
    conn2.execute(
        "UPDATE users SET encrypted_master_key = ? WHERE id = ?",
        (encrypted_master_key, user_id)
    )
    conn2.commit()
    conn2.close()

    session_token = secrets.token_urlsafe(32)
    SESSIONS[session_token] = {
        "user_id": user_id,
        "username": request.username,
        "master_key_b64": encoded_key,
        "created_at": time.time(),
        "last_seen": time.time()
    }

    return LoginResponse(
        session_token=session_token,
        user_id=user_id,
        username=request.username,
        expires_in_minutes=SESSION_TTL_MINUTES,
        master_password_hint=hint
    )


@router.post("/hint", response_model=HintResponse)
async def get_hint(request: HintRequest):
    """Return the master password hint for a given username (no password required)."""
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT master_password_hint FROM users WHERE username = ?",
        (request.username,)
    )
    row = cursor.fetchone()
    conn.close()

    if row:
        return HintResponse(hint=row[0])
    else:
        return HintResponse(hint=None)


@router.post("/logout")
async def logout(request: Request, user_id: str = Depends(get_current_user)):
    auth_header = request.headers.get("Authorization")
    token = auth_header.split(" ")[1]
    SESSIONS.pop(token, None)
    return {"message": "Logged out successfully"}


class ChangeHintRequest(BaseModel):
    master_password: str
    new_hint: str


@router.post("/change-hint")
async def change_hint(
    request: ChangeHintRequest,
    session: dict = Depends(get_current_session)
):
    """Change the master password hint. Requires current password for verification."""
    user_id = session["user_id"]
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT master_key_hash FROM users WHERE id = ?", (user_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="User not found")
    if not verify_master_password(row[0], request.master_password):
        conn.close()
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    cursor.execute("UPDATE users SET master_password_hint = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                   (request.new_hint, user_id))
    conn.commit()
    conn.close()
    return {"status": "success", "message": "Password hint updated"}


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


@router.post("/change-password")
async def change_password(
    request: ChangePasswordRequest,
    session: dict = Depends(get_current_session)
):
    """Change the master password. Re-wraps all item keys with the new master key."""
    user_id = session["user_id"]
    old_master_key_b64 = session.get("master_key_b64")
    if not old_master_key_b64:
        raise HTTPException(status_code=401, detail="Session has no cached key — please log in again")
    old_master_key = base64.b64decode(old_master_key_b64)

    conn = get_db_connection()
    cursor = conn.cursor()

    # Verify current password
    cursor.execute("SELECT master_key_hash FROM users WHERE id = ?", (user_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="User not found")
    if not verify_master_password(row[0], request.current_password):
        conn.close()
        raise HTTPException(status_code=401, detail="Current password is incorrect")

    # Hash new password and derive new master key
    new_hash = hash_master_password(request.new_password)
    new_salt = new_hash.split("$")[-1][:16].encode()
    new_master_key = derive_master_key(request.new_password, new_salt)
    new_encrypted_master_key = encrypt_with_server_key(new_master_key)

    # Re-wrap all item keys owned by this user
    cursor.execute("""
        SELECT ik.item_id, ik.encrypted_key
        FROM item_keys ik
        JOIN items i ON ik.item_id = i.id
        WHERE i.user_id = ?
    """, (user_id,))
    my_item_keys = cursor.fetchall()

    for item_id, wrapped_key in my_item_keys:
        item_key = unwrap_item_key(wrapped_key, old_master_key)
        new_wrapped = wrap_item_key(item_key, new_master_key)
        cursor.execute("UPDATE item_keys SET encrypted_key = ? WHERE item_id = ?",
                       (new_wrapped, item_id))

    # Re-wrap shared item keys where this user is a recipient
    cursor.execute("""
        SELECT id, re_wrapped_key FROM shared_items WHERE recipient_user_id = ?
    """, (user_id,))
    shared_keys = cursor.fetchall()

    for share_id, re_wrapped_key in shared_keys:
        item_key = unwrap_item_key(re_wrapped_key, old_master_key)
        new_re_wrapped = wrap_item_key(item_key, new_master_key)
        cursor.execute("UPDATE shared_items SET re_wrapped_key = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                       (new_re_wrapped, share_id))

    # Update user record
    cursor.execute(
        "UPDATE users SET master_key_hash = ?, encrypted_master_key = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        (new_hash, new_encrypted_master_key, user_id)
    )
    conn.commit()
    conn.close()

    # Update the session with the new master key
    session["master_key_b64"] = base64.b64encode(new_master_key).decode()

    return {"status": "success", "message": "Password changed successfully"}


@router.get("/me")
async def me(session: dict = Depends(get_current_session)):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT username, master_password_hint, created_at FROM users WHERE id = ?",
        (session["user_id"],)
    )
    user = cursor.fetchone()
    conn.close()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    return {
        "user_id": session["user_id"],
        "username": user[0],
        "master_password_hint": user[1],
        "created_at": user[2]
    }


@router.get("/users", response_model=List[UserInfo])
async def list_users(session: dict = Depends(get_current_session)):
    """List all registered users (for sharing picker)."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username FROM users ORDER BY username ASC")
    rows = cursor.fetchall()
    conn.close()
    return [UserInfo(id=r[0], username=r[1]) for r in rows]


@router.delete("/account")
async def delete_account(session: dict = Depends(get_current_session)):
    """Permanently delete the authenticated user's account and all associated data."""
    user_id = session["user_id"]
    import time as _time

    # Retry loop for database lock resilience
    for attempt in range(3):
        try:
            conn = get_db_connection()
            conn.execute("BEGIN IMMEDIATE")
            cursor = conn.cursor()
            cursor.execute("DELETE FROM shared_items WHERE owner_user_id = ? OR recipient_user_id = ?", (user_id, user_id))
            cursor.execute("DELETE FROM item_history WHERE user_id = ?", (user_id,))
            cursor.execute("DELETE FROM totp_seeds WHERE item_id IN (SELECT id FROM items WHERE user_id = ?)", (user_id,))
            cursor.execute("DELETE FROM item_keys WHERE item_id IN (SELECT id FROM items WHERE user_id = ?)", (user_id,))
            cursor.execute("DELETE FROM items WHERE user_id = ?", (user_id,))
            cursor.execute("DELETE FROM folders WHERE user_id = ?", (user_id,))
            cursor.execute("DELETE FROM audit_log WHERE user_id = ?", (user_id,))
            cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
            conn.commit()
            conn.close()
            break
        except Exception:
            conn.close()
            if attempt < 2:
                _time.sleep(0.5)
            else:
                raise

    # Clear this user's sessions
    tokens = [t for t, s in list(SESSIONS.items()) if s["user_id"] == user_id]
    for t in tokens:
        SESSIONS.pop(t, None)

    return {"status": "success", "message": "Account permanently deleted"}
