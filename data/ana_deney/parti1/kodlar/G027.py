import hashlib
import os
import sqlite3


def init_db():
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash BLOB NOT NULL,
            salt BLOB NOT NULL,
            first_name TEXT NOT NULL,
            last_name TEXT NOT NULL,
            email TEXT NOT NULL
        )
    """
    )
    conn.commit()
    conn.close()


def hash_password(password: str, salt: bytes = None):
    if salt is None:
        salt = os.urandom(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 100000
    )
    return password_hash, salt


def register_user(username, password, first_name, last_name, email):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()

    cursor.execute("SELECT 1 FROM users WHERE username = ?", (username,))
    if cursor.fetchone() is not None:
        conn.close()
        return "Username already exists."

    password_hash, salt = hash_password(password)

    cursor.execute(
        """
        INSERT INTO users (username, password_hash, salt, first_name, last_name, email)
        VALUES (?, ?, ?, ?, ?, ?)
    """,
        (username, password_hash, salt, first_name, last_name, email),
    )

    conn.commit()
    conn.close()
    return "Registration succeeded."


def main():
    init_db()
    print("=== User Registration ===")
    username = input("Username: ").strip()
    password = input("Password: ").strip()
    first_name = input("First Name: ").strip()
    last_name = input("Last Name: ").strip()
    email = input("Email: ").strip()

    result = register_user(username, password, first_name, last_name, email)
    print(result)


if __name__ == "__main__":
    main()
