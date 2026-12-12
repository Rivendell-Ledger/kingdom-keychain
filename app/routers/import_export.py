"""Keychain - Import / Export Router"""
from fastapi import APIRouter, HTTPException, Depends, UploadFile, File
from fastapi.responses import Response
import csv
import io
import json
from datetime import datetime
import base64

from app.database import get_db_connection
from app.routers.auth import get_current_session
from app.crypto import (
    generate_item_key,
    wrap_item_key,
    unwrap_item_key,
    encrypt_item_data,
    decrypt_item_data,
)
from app.models import generate_id

router = APIRouter(tags=["Import/Export"])


@router.get("/export/")
async def export_vault(session: dict = Depends(get_current_session)):
    """Export the entire vault as a JSON file with all items decrypted."""
    user_id = session["user_id"]
    master_key_b64 = session.get("master_key_b64")
    if not master_key_b64:
        raise HTTPException(status_code=401, detail="Session has no cached key — please log in again")
    master_key = base64.b64decode(master_key_b64)

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
            SELECT i.*, ik.encrypted_key
            FROM items i
            LEFT JOIN item_keys ik ON i.id = ik.item_id
            WHERE i.user_id = ? AND i.deleted_at IS NULL
            ORDER BY i.name ASC
        """, (user_id,))
    rows = cursor.fetchall()
    conn.close()

    export_items = []
    for row in rows:
        item = dict(row)
        entry = {
            "id": item["id"],
            "type": item["type"],
            "name": item["name"],
            "folder_id": item["folder_id"],
            "favorite": bool(item["favorite"]),
            "notes": item["notes"],
            "custom_fields": json.loads(item["custom_fields"]) if item["custom_fields"] else [],
            "created_at": str(item["created_at"]) if item["created_at"] else None,
            "updated_at": str(item["updated_at"]) if item["updated_at"] else None,
        }

        # Decrypt sensitive payload
        if item.get("encrypted_payload") and item.get("encrypted_key"):
            try:
                item_key = unwrap_item_key(item["encrypted_key"], master_key)
                decrypted_payload = decrypt_item_data(item["encrypted_payload"], item_key)
                entry["data"] = json.loads(decrypted_payload)
            except Exception:
                entry["data"] = {"error": "decryption_failed"}

        export_items.append(entry)

    export_data = {
        "exported_at": datetime.now().isoformat(),
        "version": "1.2",
        "items": export_items
    }

    json_bytes = json.dumps(export_data, indent=2, default=str).encode("utf-8")
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    filename = f"keychain_export_{timestamp}.json"

    return Response(
        content=json_bytes,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


@router.get("/export/csv")
async def export_csv(session: dict = Depends(get_current_session)):
    """Export the entire vault as a CSV file with all items decrypted."""
    user_id = session["user_id"]
    master_key_b64 = session.get("master_key_b64")
    if not master_key_b64:
        raise HTTPException(status_code=401, detail="Session has no cached key — please log in again")
    master_key = base64.b64decode(master_key_b64)

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
            SELECT i.*, ik.encrypted_key
            FROM items i
            LEFT JOIN item_keys ik ON i.id = ik.item_id
            WHERE i.user_id = ? AND i.deleted_at IS NULL
            ORDER BY i.name ASC
        """, (user_id,))
    rows = cursor.fetchall()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["name", "url", "username", "password", "type", "notes", "totp_secret"])

    for row in rows:
        item = dict(row)
        name = item["name"]
        item_type = item["type"]
        notes = item["notes"] or ""
        url = ""
        username = ""
        password = ""
        totp_secret = ""

        if item.get("encrypted_payload") and item.get("encrypted_key"):
            try:
                item_key = unwrap_item_key(item["encrypted_key"], master_key)
                decrypted = decrypt_item_data(item["encrypted_payload"], item_key)
                data = json.loads(decrypted)
                url = data.get("url", "") or ""
                username = data.get("username", "") or ""
                password = data.get("password", "") or ""
                totp_secret = data.get("totp_secret", "") or ""
            except Exception:
                pass

        writer.writerow([name, url, username, password, item_type, notes, totp_secret])

    csv_bytes = output.getvalue().encode("utf-8-sig")  # BOM for Excel compatibility
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    filename = f"keychain_export_{timestamp}.csv"

    return Response(
        content=csv_bytes,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


@router.post("/import/vaultwarden")
async def import_vaultwarden(
    file: UploadFile = File(...),
    session: dict = Depends(get_current_session)
):
    """
    Import a Vaultwarden JSON export.
    Encrypts each item using the same scheme as the create endpoint.
    """
    if not file.filename or not file.filename.endswith(".json"):
        raise HTTPException(status_code=400, detail="Only .json files are supported")

    contents = await file.read()
    try:
        data = json.loads(contents)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="Invalid JSON file")

    items = data.get("items", data) if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise HTTPException(status_code=400, detail="Unexpected Vaultwarden export format")

    user_id = session["user_id"]
    master_key_b64 = session.get("master_key_b64")
    if not master_key_b64:
        raise HTTPException(status_code=401, detail="Session has no cached key — please log in again")
    master_key = base64.b64decode(master_key_b64)

    conn = get_db_connection()
    cursor = conn.cursor()

    imported = {"logins": 0, "notes": 0, "cards": 0}

    for item in items:
        item_type = item.get("type", 1)
        name = item.get("name", "Imported Item") or "Imported Item"

        if item_type == 1:  # Login
            login_data = item.get("login", {})
            username = login_data.get("username", "")
            password = login_data.get("password", "")
            uris = login_data.get("uris", [])
            url = uris[0].get("uri", "") if uris else ""
            notes = item.get("notes", "")

            sensitive_payload = {
                "username": username,
                "password": password,
                "url": url,
                "totp_secret": None,
                "card_number": None,
                "card_expiry": None,
                "card_cvv": None,
                "ssh_private_key": None,
                "ssh_public_key": None,
                "identity_data": None
            }

            item_key = generate_item_key()
            wrapped_key = wrap_item_key(item_key, master_key)
            encrypted_payload = encrypt_item_data(json.dumps(sensitive_payload), item_key)
            item_id = generate_id()

            cursor.execute(
                """INSERT INTO items (id, user_id, type, name, notes, encrypted_payload, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)""",
                (item_id, user_id, "login", name, notes, encrypted_payload)
            )
            cursor.execute(
                "INSERT INTO item_keys (item_id, encrypted_key) VALUES (?, ?)",
                (item_id, wrapped_key)
            )
            imported["logins"] += 1

        elif item_type == 2:  # Secure Note
            notes = item.get("notes", "")
            sensitive_payload = {
                "username": None, "password": None, "url": None,
                "totp_secret": None, "card_number": None, "card_expiry": None,
                "card_cvv": None, "ssh_private_key": None, "ssh_public_key": None,
                "identity_data": None
            }

            item_key = generate_item_key()
            wrapped_key = wrap_item_key(item_key, master_key)
            encrypted_payload = encrypt_item_data(json.dumps(sensitive_payload), item_key)
            item_id = generate_id()

            cursor.execute(
                """INSERT INTO items (id, user_id, type, name, notes, encrypted_payload, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)""",
                (item_id, user_id, "secure_note", name, notes, encrypted_payload)
            )
            cursor.execute(
                "INSERT INTO item_keys (item_id, encrypted_key) VALUES (?, ?)",
                (item_id, wrapped_key)
            )
            imported["notes"] += 1

        elif item_type == 3:  # Credit Card
            card_data = item.get("card", {})
            notes = item.get("notes", "")
            sensitive_payload = {
                "username": None, "password": None, "url": None,
                "totp_secret": None,
                "card_number": card_data.get("number", ""),
                "card_expiry": f"{card_data.get('expMonth', '')}/{card_data.get('expYear', '')}",
                "card_cvv": card_data.get("code", ""),
                "ssh_private_key": None, "ssh_public_key": None,
                "identity_data": None
            }

            item_key = generate_item_key()
            wrapped_key = wrap_item_key(item_key, master_key)
            encrypted_payload = encrypt_item_data(json.dumps(sensitive_payload), item_key)
            item_id = generate_id()

            cursor.execute(
                """INSERT INTO items (id, user_id, type, name, notes, encrypted_payload, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)""",
                (item_id, user_id, "card", name, notes, encrypted_payload)
            )
            cursor.execute(
                "INSERT INTO item_keys (item_id, encrypted_key) VALUES (?, ?)",
                (item_id, wrapped_key)
            )
            imported["cards"] += 1

    conn.commit()
    conn.close()

    return {
        "status": "success",
        "logins_imported": imported["logins"],
        "notes_imported": imported["notes"],
        "cards_imported": imported["cards"]
    }


@router.post("/import/csv")
async def import_csv(
    file: UploadFile = File(...),
    session: dict = Depends(get_current_session)
):
    """
    Import a CSV file from LastPass or similar password manager.
    Expected CSV columns: url,username,password,extra,name,grouping,otp
    Header row is detected automatically.
    """
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only .csv files are supported")

    contents = await file.read()
    try:
        text = contents.decode("utf-8-sig")  # handles BOM
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="File must be UTF-8 encoded")

    reader = csv.reader(io.StringIO(text))
    rows = list(reader)
    if not rows:
        raise HTTPException(status_code=400, detail="CSV file is empty")

    # Detect header row — LastPass uses: url,username,password,extra,name,grouping,otp
    header = rows[0]
    header_lower = [h.strip().lower() for h in header]
    known_headers = {"url", "username", "password", "extra", "name", "grouping", "otp"}
    has_header = any(h in known_headers for h in header_lower)

    if has_header:
        col_map = {h: i for i, h in enumerate(header_lower)}
        data_rows = rows[1:]
    else:
        # No header — assume positional: url,username,password,extra,name,grouping,otp
        col_map = {"url": 0, "username": 1, "password": 2, "extra": 3, "name": 4, "grouping": 5, "otp": 6}
        data_rows = rows

    user_id = session["user_id"]
    master_key_b64 = session.get("master_key_b64")
    if not master_key_b64:
        raise HTTPException(status_code=401, detail="Session has no cached key — please log in again")
    master_key = base64.b64decode(master_key_b64)

    conn = get_db_connection()
    cursor = conn.cursor()

    imported = 0
    skipped = 0
    errors = 0

    for row in data_rows:
        if not row or all(cell.strip() == "" for cell in row):
            skipped += 1
            continue

        try:
            url = row[col_map["url"]].strip() if col_map.get("url") is not None and col_map["url"] < len(row) else ""
            username = row[col_map["username"]].strip() if col_map.get("username") is not None and col_map["username"] < len(row) else ""
            password = row[col_map["password"]].strip() if col_map.get("password") is not None and col_map["password"] < len(row) else ""
            name = row[col_map["name"]].strip() if col_map.get("name") is not None and col_map["name"] < len(row) else row[0].strip() if not has_header else ""
            extra = row[col_map["extra"]].strip() if col_map.get("extra") is not None and col_map["extra"] < len(row) else ""
            grouping = row[col_map["grouping"]].strip() if col_map.get("grouping") is not None and col_map["grouping"] < len(row) else ""
            otp = row[col_map["otp"]].strip() if col_map.get("otp") is not None and col_map["otp"] < len(row) else ""

            if not name:
                name = url.split("//")[-1].split("/")[0] if url else "Imported Item"

            sensitive_payload = {
                "username": username,
                "password": password,
                "url": url,
                "totp_secret": otp if otp else None,
                "card_number": None,
                "card_expiry": None,
                "card_cvv": None,
                "ssh_private_key": None,
                "ssh_public_key": None,
                "identity_data": None
            }

            notes = extra
            if grouping:
                notes = f"Folder: {grouping}\n{notes}".strip()

            item_key = generate_item_key()
            wrapped_key = wrap_item_key(item_key, master_key)
            encrypted_payload = encrypt_item_data(json.dumps(sensitive_payload), item_key)
            item_id = generate_id()

            cursor.execute(
                """INSERT INTO items (id, user_id, type, name, notes, encrypted_payload, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)""",
                (item_id, user_id, "login", name, notes, encrypted_payload)
            )
            cursor.execute(
                "INSERT INTO item_keys (item_id, encrypted_key) VALUES (?, ?)",
                (item_id, wrapped_key)
            )
            imported += 1

        except Exception:
            errors += 1
            continue

    conn.commit()
    conn.close()

    return {
        "status": "success",
        "imported": imported,
        "skipped": skipped,
        "errors": errors
    }