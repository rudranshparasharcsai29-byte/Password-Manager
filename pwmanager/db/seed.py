import sys
sys.path.insert(0, ".")

from faker import Faker
from argon2 import PasswordHasher
from core.crypto import (
    generate_salt, derive_key, create_verifier, encrypt_entry
)
from db.mockdb import MockDB
from models.schemas import User, Entry, EntryData

fake = Faker()
ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16
)

SITES = [
    ("github.com", "developer"),
    ("gitlab.com", "devops"),
    ("aws.amazon.com", "cloud-engineer"),
    ("console.firebase.google.com", "firebase-admin"),
    ("dashboard.heroku.com", "heroku-user"),
    ("vercel.com", "vercel-dev"),
    ("cloud.digitalocean.com", "do-user"),
    ("console.cloud.google.com", "gcp-engineer"),
    ("portal.azure.com", "azure-dev"),
    ("bitbucket.org", "bitbucket-user"),
]

TAGS_POOL = ["work", "personal", "finance", "social", "dev", "admin", "backup"]


def create_demo_user(db: MockDB, username: str, master_password: str) -> User:
    salt = generate_salt()
    argon2_hash = ph.hash(master_password + salt.hex())
    key = derive_key(master_password, salt)
    verifier = create_verifier(key)

    user = User(
        id=0,
        username=username,
        salt=salt,
        argon2_params="argon2id$v=19$m=65536,t=3,p=4",
        verifier=verifier,
    )
    db.create_user(user)
    return user


def create_demo_entries(db: MockDB, user: User, master_password: str, count: int = 15):
    key = derive_key(master_password, user.salt)

    for i in range(count):
        site, username = fake.random_element(SITES)
        entry_data = EntryData(
            site=site,
            username=fake.user_name() + str(i),
            password=fake.password(length=16, special_chars=True),
            notes=fake.sentence(nb_words=10),
            tags=fake.random_elements(TAGS_POOL, length=fake.random_int(1, 3), unique=True),
            totp_secret=fake.sha256()[:32] if fake.boolean(0.3) else None,
        )
        blob = encrypt_entry(key, user.id, i + 1, entry_data.model_dump())
        entry = Entry(id=0, user_id=user.id, blob=blob)
        db.create_entry(entry)

    print(f"Created {count} demo entries for {user.username}")


def main():
    db = MockDB()

    if db.get_user_by_username("demo"):
        print("Demo user already exists")
        return

    master_password = "DemoPass123!@#"
    user = create_demo_user(db, "demo", master_password)
    create_demo_entries(db, user, master_password, 20)

    print(f"\nDemo user created:")
    print(f"  Username: demo")
    print(f"  Master Password: {master_password}")


if __name__ == "__main__":
    main()