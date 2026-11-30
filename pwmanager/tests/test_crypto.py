import pytest
from argon2 import PasswordHasher
from core.crypto import (
    generate_salt, derive_key, verify_key, create_verifier, check_verifier,
    encrypt_entry, decrypt_entry, constant_time_compare
)

ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16
)


class TestCrypto:
    def test_generate_salt_length(self):
        salt = generate_salt()
        assert len(salt) == 16
        assert isinstance(salt, bytes)

    def test_salt_uniqueness(self):
        salts = {generate_salt() for _ in range(100)}
        assert len(salts) == 100

    def test_derive_key_deterministic(self):
        salt = generate_salt()
        pw = "test-master-password"
        key1 = derive_key(pw, salt)
        key2 = derive_key(pw, salt)
        assert key1 == key2
        assert len(key1) == 32

    def test_verify_key_correct(self):
        salt = generate_salt()
        pw = "correct-password"
        stored_hash = ph.hash(pw + salt.hex())
        assert verify_key(pw, salt, stored_hash) is True

    def test_verify_key_incorrect(self):
        salt = generate_salt()
        stored_hash = ph.hash("correct" + salt.hex())
        assert verify_key("wrong", salt, stored_hash) is False

    def test_create_and_check_verifier(self):
        key = b"0" * 32
        verifier = create_verifier(key)
        assert check_verifier(key, verifier) is True
        assert len(verifier) == 12 + 16 + 8

    def test_check_verifier_wrong_key(self):
        key1 = b"0" * 32
        key2 = b"1" * 32
        verifier = create_verifier(key1)
        assert check_verifier(key2, verifier) is False

    def test_encrypt_decrypt_entry(self):
        key = b"0" * 32
        data = {"site": "example.com", "username": "user", "password": "pass123", "notes": "", "tags": []}
        blob = encrypt_entry(key, 1, 42, data)
        decrypted = decrypt_entry(key, 1, 42, blob)
        assert decrypted == data

    def test_decrypt_wrong_user_id_fails(self):
        key = b"0" * 32
        data = {"site": "example.com", "username": "user", "password": "pass123", "notes": "", "tags": []}
        blob = encrypt_entry(key, 1, 42, data)
        with pytest.raises(Exception):
            decrypt_entry(key, 999, 42, blob)

    def test_decrypt_wrong_entry_id_fails(self):
        key = b"0" * 32
        data = {"site": "example.com", "username": "user", "password": "pass123", "notes": "", "tags": []}
        blob = encrypt_entry(key, 1, 42, data)
        with pytest.raises(Exception):
            decrypt_entry(key, 1, 999, blob)

    def test_decrypt_tampered_blob_fails(self):
        key = b"0" * 32
        data = {"site": "example.com", "username": "user", "password": "pass123", "notes": "", "tags": []}
        blob = bytearray(encrypt_entry(key, 1, 42, data))
        blob[20] ^= 0xFF
        with pytest.raises(Exception):
            decrypt_entry(key, 1, 42, bytes(blob))

    def test_constant_time_compare(self):
        assert constant_time_compare(b"abc", b"abc") is True
        assert constant_time_compare(b"abc", b"abd") is False
        assert constant_time_compare(b"", b"") is True


if __name__ == "__main__":
    pytest.main([__file__, "-v"])