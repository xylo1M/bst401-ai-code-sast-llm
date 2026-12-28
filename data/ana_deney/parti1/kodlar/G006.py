import os
import sqlite3
from flask import Flask

app = Flask(__name__)


def get_server_name():
    return os.getenv("DB_SERVER", "localhost")


def get_db_name():
    return os.getenv("DB_NAME", "app_database.db")


def get_db_user():
    return os.getenv("DB_USER", "admin")


def get_db_password():
    return os.getenv("DB_PASSWORD", "secret_password")


def get_db_connection():
    db_name = get_db_name()
    conn = sqlite3.connect(db_name)
    return conn


@app.route("/")
def home():
    return "Web Application Running"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
