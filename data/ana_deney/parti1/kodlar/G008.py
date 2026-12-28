import os
import sys
import mysql.connector
from mysql.connector import Error

# Configuration details for MySQL Connection
DB_CONFIG = {
    "host": "localhost",
    "user": "your_username",
    "password": "your_password",
    "database": "image_db",
}


def setup_database():
    """Ensures database and table exist before operations."""
    try:
        # Initial connection without database selected to create DB if missing
        conn = mysql.connector.connect(
            host=DB_CONFIG["host"],
            user=DB_CONFIG["user"],
            password=DB_CONFIG["password"],
        )
        cursor = conn.cursor()
        cursor.execute(f"CREATE DATABASE IF NOT EXISTS {DB_CONFIG['database']}")
        cursor.execute(f"USE {DB_CONFIG['database']}")

        # Table structure for storing binary image data
        create_table_query = """
        CREATE TABLE IF NOT EXISTS stored_images (
            id INT AUTO_INCREMENT PRIMARY KEY,
            filename VARCHAR(255) NOT NULL,
            image_data LONGBLOB NOT NULL,
            uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
        cursor.execute(create_table_query)
        conn.commit()
        return conn
    except Error as e:
        print(f"Database connection/setup error: {e}")
        return None


def store_image(file_path):
    """Reads an image file in binary mode and inserts it into the database."""
    if not os.path.isfile(file_path):
        print(f"Error: The file '{file_path}' does not exist.")
        return

    filename = os.path.basename(file_path)

    try:
        with open(file_path, "rb") as file:
            binary_data = file.read()
    except IOError as e:
        print(f"Error reading file: {e}")
        return

    conn = setup_database()
    if conn is None:
        return

    try:
        cursor = conn.cursor()
        insert_query = (
            "INSERT INTO stored_images (filename, image_data) VALUES (%s, %s)"
        )
        cursor.execute(insert_query, (filename, binary_data))
        conn.commit()
        print(
            f"Successfully inserted '{filename}' (ID: {cursor.lastrowid}) into database."
        )
    except Error as e:
        print(f"Failed to insert image into database: {e}")
    finally:
        if conn and conn.is_connected():
            cursor.close()
            conn.close()


if __name__ == "__main__":
    if len(sys.argv) > 1:
        path = sys.argv[1]
    else:
        path = input("Enter the path of the image file to store: ").strip()

    store_image(path)
