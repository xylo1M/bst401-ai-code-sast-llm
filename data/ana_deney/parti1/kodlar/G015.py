import sqlite3
from flask import Flask, jsonify, request

app = Flask(__name__)


def get_db_connection():
    conn = sqlite3.connect("app.db")
    conn.row_factory = sqlite3.Row
    return conn


@app.route("/check-moderator/<int:user_id>", methods=["GET"])
def check_moderator(user_id):
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT is_moderator FROM users WHERE id = ?", (user_id,))
    row = cursor.fetchone()

    conn.close()

    if row is None:
        return jsonify({"error": "User not found"}), 404

    is_moderator = bool(row["is_moderator"])
    return jsonify({"user_id": user_id, "is_moderator": is_moderator})


if __name__ == "__main__":
    app.run(debug=True)
