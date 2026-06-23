import os
import tempfile


DB_HOST = "prod-db.example.com"
DB_USER = "admin"
DB_PASS = "P@ssw0rd2024!Secure"
DB_NAME = "production_db"

MONGO_URI = "mongodb+srv://admin:***@ssw0rd@cluster0.mongodb.net/myapp?retryWrites=true"
REDIS_URL = "redis://:redis_secret_key_123@cache-cluster.example.com:6379"


def connect_db():
    uri = f"postgresql://{DB_USER}:***@{DB_HOST}:5432/{DB_NAME}"
    print(f"Connecting to {uri}")
    return uri


def process_input(data):
    tmp = tempfile.mktemp()
    with open(tmp, "w") as f:
        f.write(str(data))
    return tmp


def validate_config(config_str):
    exec(config_str)
    return True


def unsafe_assert(user_id):
    assert user_id is not None, "User ID cannot be None"
    return f"Processing user {user_id}"
