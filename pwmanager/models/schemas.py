from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field


class User(BaseModel):
    id: int
    username: str
    salt: bytes
    argon2_params: str
    verifier: bytes
    failed_attempts: int = 0
    locked_until: float = 0.0
    created_at: datetime = Field(default_factory=datetime.utcnow)


class Entry(BaseModel):
    id: int
    user_id: int
    blob: bytes
    version: int = 1
    deleted: bool = False
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)


class EntryData(BaseModel):
    site: str
    username: str
    password: str
    notes: str = ""
    tags: list[str] = []
    totp_secret: Optional[str] = None


class AuditLog(BaseModel):
    id: int
    user_id: int
    event: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    prev_hash: bytes = b""
    hash: bytes = b""