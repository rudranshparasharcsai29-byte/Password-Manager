from typing import Optional, List
from db.mockdb import MockDB
from models.schemas import Entry, EntryData
from core.crypto import encrypt_entry, decrypt_entry


class VaultService:
    def __init__(self, db: MockDB):
        self.db = db

    def add_entry(self, user_id: int, key: bytes, data: EntryData) -> Entry:
        entry = Entry(id=0, user_id=user_id, blob=b"")
        self.db.create_entry(entry)
        blob = encrypt_entry(key, user_id, entry.id, data.model_dump())
        entry.blob = blob
        self.db.update_entry(entry)
        return entry

    def get_entry(self, user_id: int, key: bytes, entry_id: int) -> Optional[EntryData]:
        entry = self.db.get_entry(entry_id, user_id)
        if not entry:
            return None
        data = decrypt_entry(key, user_id, entry_id, entry.blob)
        return EntryData(**data)

    def list_entries(self, user_id: int, key: bytes) -> List[tuple[Entry, EntryData]]:
        entries = self.db.get_entries_by_user(user_id)
        result = []
        for entry in entries:
            data = decrypt_entry(key, user_id, entry.id, entry.blob)
            result.append((entry, EntryData(**data)))
        return result

    def update_entry(self, user_id: int, key: bytes, entry_id: int, data: EntryData) -> Entry:
        entry = self.db.get_entry(entry_id, user_id)
        if not entry:
            raise ValueError("Entry not found")
        blob = encrypt_entry(key, user_id, entry_id, data.model_dump())
        entry.blob = blob
        self.db.update_entry(entry)
        return entry

    def delete_entry(self, user_id: int, entry_id: int) -> None:
        self.db.delete_entry(entry_id, user_id)

    def search_entries(self, user_id: int, key: bytes, query: str, tags: List[str]) -> List[tuple[Entry, EntryData]]:
        all_entries = self.list_entries(user_id, key)
        query = query.lower()
        filtered = []
        for entry, data in all_entries:
            if query and query not in data.site.lower() and query not in data.username.lower():
                continue
            if tags and not any(tag in data.tags for tag in tags):
                continue
            filtered.append((entry, data))
        return filtered