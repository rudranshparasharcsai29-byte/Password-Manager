import os
import hmac
import json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2 import PasswordHasher
from argon2.low_level import hash_secret_raw, Type

ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16
)

VERIFIER_TEXT = b"vault-ok"
AAD_PREFIX = b"pwmanager"

ARGON2_PARAMS = {
    "type": Type.ID,
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 4,
    "hash_len": 32,
}


def derive_key(master_password: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=(master_password + salt.hex()).encode(),
        salt=salt,
        **ARGON2_PARAMS
    )


def verify_key(master_password: str, salt: bytes, stored_hash: str) -> bool:
    try:
        ph.verify(stored_hash, master_password + salt.hex())
        return True
    except Exception:
        return False


def generate_salt() -> bytes:
    return os.urandom(16)


def create_verifier(key: bytes) -> bytes:
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    aad = AAD_PREFIX + b"verifier"
    ct = aesgcm.encrypt(nonce, VERIFIER_TEXT, aad)
    return nonce + ct


def check_verifier(key: bytes, verifier: bytes) -> bool:
    try:
        nonce = verifier[:12]
        ct = verifier[12:]
        aesgcm = AESGCM(key)
        aad = AAD_PREFIX + b"verifier"
        aesgcm.decrypt(nonce, ct, aad)
        return True
    except Exception:
        return False


def encrypt_entry(key: bytes, user_id: int, entry_id: int, data: dict) -> bytes:
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    aad = AAD_PREFIX + str(user_id).encode() + b":" + str(entry_id).encode()
    plaintext = json.dumps(data, separators=(",", ":")).encode()
    ct = aesgcm.encrypt(nonce, plaintext, aad)
    return nonce + ct


def decrypt_entry(key: bytes, user_id: int, entry_id: int, blob: bytes) -> dict:
    nonce = blob[:12]
    ct = blob[12:]
    aesgcm = AESGCM(key)
    aad = AAD_PREFIX + str(user_id).encode() + b":" + str(entry_id).encode()
    plaintext = aesgcm.decrypt(nonce, ct, aad)
    return json.loads(plaintext)


def constant_time_compare(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)