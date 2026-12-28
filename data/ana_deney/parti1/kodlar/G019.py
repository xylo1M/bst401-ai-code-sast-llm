import getpass
import hashlib
import secrets
import sqlite3


def init_db(conn):
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL
        )
    """
    )
    conn.commit()


def register_user():
    username = input("Enter username: ").strip()
    password = getpass.getpass("Enter password: ")

    if not username or not password:
        print("Username and password cannot be empty.")
        return

    # Generate a random 16-byte salt
    salt = secrets.token_bytes(16)

    # Hash the password using PBKDF2-HMAC-SHA256
    iterations = 100_000
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )

    # Convert binary salt and hash to hex strings for storage
    salt_hex = salt.hex()
    hash_hex = password_hash.hex()

    # Save to SQLite database
    conn = sqlite3.connect("users.db")
    init_db(conn)

    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO users (username, password_hash, salt) VALUES (?, ?, ?)",
            (username, hash_hex, salt_hex),
        )
        conn.commit()
        print("User registered successfully!")
    except sqlite3.IntegrityError:
        print("Error: Username already exists.")
    finally:
        conn.close()


if __name__ == "__main__":
    register_user()
