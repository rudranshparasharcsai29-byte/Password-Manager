import hashlib
import requests
from typing import List


HIBP_API = "https://api.pwnedpasswords.com/range/"


def check_password_breach(password: str) -> int:
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        resp = requests.get(HIBP_API + prefix, timeout=5)
        resp.raise_for_status()
        for line in resp.text.splitlines():
            h, count = line.split(":")
            if h == suffix:
                return int(count)
    except Exception:
        return -1
    return 0


def check_passwords_batch(passwords: List[str]) -> dict[str, int]:
    results = {}
    for pw in passwords:
        results[pw] = check_password_breach(pw)
    return results