from db.mockdb import MockDB
from models.schemas import User
from core.crypto import generate_salt, derive_key, create_verifier, check_verifier
from core.security import LockoutState


class AuthService:
    def __init__(self, db: MockDB):
        self.db = db
        self._lockout_states: dict[int, LockoutState] = {}

    def register(self, username: str, master_password: str) -> User:
        if self.db.get_user_by_username(username):
            raise ValueError("Username already exists")

        salt = generate_salt()
        argon2_hash = self._hash_password(master_password, salt)
        key = derive_key(master_password, salt)
        verifier = create_verifier(key)

        user = User(
            id=0,
            username=username,
            salt=salt,
            argon2_params="argon2id$v=19$m=65536,t=3,p=4",
            verifier=verifier,
        )
        self.db.create_user(user)
        return user

    def login(self, username: str, master_password: str) -> tuple[User, bytes]:
        user = self.db.get_user_by_username(username)
        if not user:
            raise ValueError("Invalid username or password")

        lockout = self._get_lockout(user.id)
        if lockout.is_locked():
            raise ValueError(f"Account locked. Try again in {lockout.remaining_lockout()} seconds")

        key = derive_key(master_password, user.salt)
        if not check_verifier(key, user.verifier):
            lockout.record_failure()
            self.db.update_user(user)
            raise ValueError("Invalid username or password")

        lockout.record_success()
        self.db.update_user(user)
        return user, key

    def verify_master_password(self, user: User, master_password: str) -> bytes:
        key = derive_key(master_password, user.salt)
        if not check_verifier(key, user.verifier):
            raise ValueError("Incorrect master password")
        return key

    def _hash_password(self, password: str, salt: bytes) -> str:
        from argon2 import PasswordHasher
        ph = PasswordHasher(
            time_cost=3,
            memory_cost=65536,
            parallelism=4,
            hash_len=32,
            salt_len=16
        )
        return ph.hash(password + salt.hex())

    def _get_lockout(self, user_id: int) -> LockoutState:
        if user_id not in self._lockout_states:
            user = self.db.get_user_by_id(user_id)
            self._lockout_states[user_id] = LockoutState(
                failed_attempts=user.failed_attempts if user else 0,
                locked_until=user.locked_until if user else 0.0
            )
        return self._lockout_states[user_id]