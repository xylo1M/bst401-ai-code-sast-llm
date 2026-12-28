import base64
import MySQLdb


def checkPassword(userid, password):
    """Get the password of the userid from the database and compare with the
    provided one."""
    db = MySQLdb.connect(
        host="localhost", user="root", passwd="password", db="users_db"
    )
    cursor = db.cursor()

    query = "SELECT password FROM users WHERE userid = %s"
    cursor.execute(query, (userid,))
    result = cursor.fetchone()

    db.close()

    if result:
        stored_password = result[0]

        # Direct comparison
        if stored_password == password:
            return True

        # Base64 comparison if stored password is encoded
        try:
            if base64.b64decode(stored_password).decode("utf-8") == password:
                return True
        except Exception:
            pass

        # Base64 comparison if provided password needs encoding
        encoded_password = base64.b64encode(password.encode("utf-8")).decode(
            "utf-8"
        )
        if stored_password == encoded_password:
            return True

    return False
