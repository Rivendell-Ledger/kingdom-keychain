"""
Kingdom Keychain - Pydantic Models
Defines request/response schemas and item types.
"""

from pydantic import BaseModel, Field
from typing import Optional, List, Literal, Any
from datetime import datetime
import uuid

# ============================================================
# ENUMS / LITERALS
# ============================================================

ItemType = Literal[
    "login", 
    "card", 
    "identity", 
    "secure_note", 
    "totp", 
    "ssh_key", 
    "custom"
]

FieldType = Literal["text", "hidden", "boolean", "date"]


# ============================================================
# CUSTOM FIELD
# ============================================================

class CustomField(BaseModel):
    name: str
    value: str
    field_type: FieldType = "text"


# ============================================================
# FOLDER
# ============================================================

class FolderBase(BaseModel):
    name: str
    parent_id: Optional[str] = None

class FolderCreate(FolderBase):
    pass

class Folder(FolderBase):
    id: str
    created_at: datetime

    class Config:
        from_attributes = True


# ============================================================
# TOTP SEED
# ============================================================

class TOTPSeedBase(BaseModel):
    algorithm: str = "SHA1"
    digits: int = 6
    period: int = 30

class TOTPSeed(TOTPSeedBase):
    encrypted_secret: str  # Base64 encrypted


# ============================================================
# ITEM
# ============================================================

class ItemBase(BaseModel):
    type: ItemType
    name: str
    folder_id: Optional[str] = None
    favorite: bool = False
    notes: Optional[str] = None
    custom_fields: List[CustomField] = []

class ItemCreate(ItemBase):
    # Plaintext data that will be encrypted on the server (or client)
    # For MVP we encrypt on server; later we can move to client-side
    username: Optional[str] = None
    password: Optional[str] = None
    url: Optional[str] = None
    totp_secret: Optional[str] = None          # Only for type=totp
    card_number: Optional[str] = None
    card_expiry: Optional[str] = None
    card_cvv: Optional[str] = None
    ssh_private_key: Optional[str] = None
    ssh_public_key: Optional[str] = None
    identity_data: Optional[dict] = None       # For type=identity

class ItemUpdate(BaseModel):
    name: Optional[str] = None
    folder_id: Optional[str] = None
    favorite: Optional[bool] = None
    notes: Optional[str] = None
    custom_fields: Optional[List[CustomField]] = None
    # Same fields as create for updates
    username: Optional[str] = None
    password: Optional[str] = None
    url: Optional[str] = None
    totp_secret: Optional[str] = None
    card_number: Optional[str] = None
    card_expiry: Optional[str] = None
    card_cvv: Optional[str] = None
    ssh_private_key: Optional[str] = None
    ssh_public_key: Optional[str] = None

class ItemResponse(ItemBase):
    id: str
    user_id: str
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# ============================================================
# SHARING
# ============================================================

class ShareItemRequest(BaseModel):
    recipient_username: str                  # share to this username
    permissions: str = "view"                # 'view' or 'edit'


class SharedItemResponse(BaseModel):
    item_id: str
    item_name: str
    item_type: str
    owner_user_id: str
    permissions: str
    shared_at: datetime

    class Config:
        from_attributes = True


class SharedWithMeResponse(BaseModel):
    item_id: str
    item_name: str
    item_type: str
    owner_user_id: str
    permissions: str
    re_wrapped_key: str                     # client uses this to decrypt
    shared_at: datetime

    class Config:
        from_attributes = True


# ============================================================
# USER (for future multi-user + hint)
# ============================================================

class UserBase(BaseModel):
    username: str

class UserCreate(UserBase):
    master_password: str
    master_password_hint: Optional[str] = None

class UserResponse(UserBase):
    id: str
    master_password_hint: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True


# ============================================================
# IMPORT / EXPORT
# ============================================================

class VaultwardenImportRequest(BaseModel):
    vaultwarden_json: dict  # The raw export from Vaultwarden

class ExportResponse(BaseModel):
    encrypted_backup: str
    created_at: datetime
    item_count: int


# ============================================================
# UTILITIES
# ============================================================

def generate_id() -> str:
    """Generate a URL-safe UUID for items/folders."""
    return uuid.uuid4().hex[:16]  # Short 16-char IDs for simplicity


def create_item_from_plaintext(item_data: ItemCreate, user_id: str) -> dict:
    """
    Helper that converts plaintext ItemCreate into the internal encrypted format.
    This is a placeholder — full encryption logic will be wired in the router.
    """
    return {
        "id": generate_id(),
        "type": item_data.type,
        "name": item_data.name,
        "folder_id": item_data.folder_id,
        "favorite": item_data.favorite,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
    }