import pyotp
from typing import Optional


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def get_totp_code(secret: str) -> str:
    totp = pyotp.TOTP(secret)
    return totp.now()


def get_totp_uri(secret: str, account: str, issuer: str = "PasswordManager") -> str:
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(account, issuer_name=issuer)


def verify_totp_code(secret: str, code: str) -> bool:
    totp = pyotp.TOTP(secret)
    return totp.verify(code)