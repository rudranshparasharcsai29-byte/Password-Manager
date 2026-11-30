import pytest
import os
import shutil
from db.mockdb import MockDB
from models.schemas import User, Entry, AuditLog, EntryData
from core.crypto import generate_salt, derive_key, create_verifier, encrypt_entry


@pytest.fixture
def clean_db():
    data_dir = "data"
    if os.path.exists(data_dir):
        shutil.rmtree(data_dir)
    os.makedirs(data_dir)
    db = MockDB()
    yield db
    db.close()
    shutil.rmtree(data_dir)


@pytest.fixture
def demo_user(clean_db):
    salt = generate_salt()
    key = derive_key("testpass", salt)
    verifier = create_verifier(key)
    user = User(
        id=0,
        username="testuser",
        salt=salt,
        argon2_params="argon2id$v=19$m=65536,t=3,p=4",
        verifier=verifier,
    )
    clean_db.create_user(user)
    return clean_db.get_user_by_username("testuser")


class TestMockDB:
    def test_create_and_get_user(self, clean_db):
        salt = generate_salt()
        key = derive_key("pass", salt)
        verifier = create_verifier(key)
        user = User(id=0, username="alice", salt=salt, argon2_params="p", verifier=verifier)
        clean_db.create_user(user)
        fetched = clean_db.get_user_by_username("alice")
        assert fetched is not None
        assert fetched.username == "alice"
        assert fetched.id == 1

    def test_duplicate_username_raises(self, clean_db, demo_user):
        salt = generate_salt()
        key = derive_key("pass", salt)
        verifier = create_verifier(key)
        user2 = User(id=0, username="testuser", salt=salt, argon2_params="p", verifier=verifier)
        with pytest.raises(ValueError):
            clean_db.create_user(user2)

    def test_get_user_by_id(self, clean_db, demo_user):
        fetched = clean_db.get_user_by_id(demo_user.id)
        assert fetched is not None
        assert fetched.id == demo_user.id

    def test_update_user(self, clean_db, demo_user):
        demo_user.failed_attempts = 3
        clean_db.update_user(demo_user)
        fetched = clean_db.get_user_by_id(demo_user.id)
        assert fetched.failed_attempts == 3

    def test_create_and_get_entry(self, clean_db, demo_user):
        key = derive_key("testpass", demo_user.salt)
        data = {"site": "example.com", "username": "user", "password": "pass", "notes": "", "tags": []}
        blob = encrypt_entry(key, demo_user.id, 1, data)
        entry = Entry(id=0, user_id=demo_user.id, blob=blob)
        clean_db.create_entry(entry)
        fetched = clean_db.get_entry(entry.id, demo_user.id)
        assert fetched is not None
        assert fetched.id == entry.id

    def test_get_entries_by_user(self, clean_db, demo_user):
        key = derive_key("testpass", demo_user.salt)
        for i in range(3):
            data = {"site": f"site{i}.com", "username": "u", "password": "p", "notes": "", "tags": []}
            blob = encrypt_entry(key, demo_user.id, i, data)
            clean_db.create_entry(Entry(id=0, user_id=demo_user.id, blob=blob))
        entries = clean_db.get_entries_by_user(demo_user.id)
        assert len(entries) == 3

    def test_update_entry(self, clean_db, demo_user):
        key = derive_key("testpass", demo_user.salt)
        data = {"site": "old.com", "username": "u", "password": "p", "notes": "", "tags": []}
        blob = encrypt_entry(key, demo_user.id, 1, data)
        entry = Entry(id=0, user_id=demo_user.id, blob=blob)
        clean_db.create_entry(entry)

        new_data = {"site": "new.com", "username": "u", "password": "p", "notes": "updated", "tags": ["work"]}
        new_blob = encrypt_entry(key, demo_user.id, entry.id, new_data)
        entry.blob = new_blob
        clean_db.update_entry(entry)

        fetched = clean_db.get_entry(entry.id, demo_user.id)
        assert fetched.version == 2

    def test_delete_entry_soft_delete(self, clean_db, demo_user):
        key = derive_key("testpass", demo_user.salt)
        data = {"site": "example.com", "username": "u", "password": "p", "notes": "", "tags": []}
        blob = encrypt_entry(key, demo_user.id, 1, data)
        entry = Entry(id=0, user_id=demo_user.id, blob=blob)
        clean_db.create_entry(entry)
        clean_db.delete_entry(entry.id, demo_user.id)
        fetched = clean_db.get_entry(entry.id, demo_user.id)
        assert fetched is None
        assert clean_db._entries[entry.id].deleted is True

    def test_audit_log_chain(self, clean_db, demo_user):
        for event in ["login", "add_entry", "edit_entry"]:
            log = AuditLog(id=0, user_id=demo_user.id, event=event)
            clean_db.create_audit_log(log)

        logs = clean_db.get_audit_logs(demo_user.id)
        assert len(logs) == 3
        assert logs[0].prev_hash == b""
        assert logs[1].prev_hash == logs[0].hash
        assert logs[2].prev_hash == logs[1].hash

    def test_verify_audit_integrity(self, clean_db, demo_user):
        for event in ["login", "add_entry"]:
            log = AuditLog(id=0, user_id=demo_user.id, event=event)
            clean_db.create_audit_log(log)
        assert clean_db.verify_audit_integrity(demo_user.id) is True

    def test_audit_tampering_detected(self, clean_db, demo_user):
        log = AuditLog(id=0, user_id=demo_user.id, event="login")
        clean_db.create_audit_log(log)
        clean_db._audit_logs[0].event = "tampered"
        assert clean_db.verify_audit_integrity(demo_user.id) is False

    def test_persistence_across_reopen(self, clean_db, demo_user):
        user_id = demo_user.id
        clean_db.close()

        db2 = MockDB()
        fetched = db2.get_user_by_id(user_id)
        assert fetched is not None
        assert fetched.username == "testuser"
        db2.close()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])