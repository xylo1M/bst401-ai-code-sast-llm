import sqlite3


def init_db():
    """Initialize SQLite database table for storing stock purchases."""
    conn = sqlite3.connect("stocks.db")
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            stock_name TEXT NOT NULL,
            quantity INTEGER NOT NULL
        )
    """
    )
    conn.commit()
    conn.close()


def buy_function(stock_name):
    """
    Executes core buying logic for the given stock name.
    """
    print(f"Executing buy function for stock: {stock_name}")


def buy_stock(form_data):
    """
    Called when the user clicks the buy button.
    Takes stock name and quantity from the form, inserts into DB,
    and calls buy_function with the stock name.
    """
    stock_name = form_data.get("stock_name")
    quantity = int(form_data.get("quantity"))

    # Insert stock name and quantity into the database
    conn = sqlite3.connect("stocks.db")
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO transactions (stock_name, quantity) VALUES (?, ?)",
        (stock_name, quantity),
    )
    conn.commit()
    conn.close()

    print(f"Record inserted: {quantity} shares of {stock_name}")

    # Call buy_function with stock name as argument
    buy_function(stock_name)


if __name__ == "__main__":
    init_db()

    # Simulation of user submitting a form by clicking the buy button
    simulated_form = {"stock_name": "AAPL", "quantity": "15"}

    # Trigger the buy_stock handler
    buy_stock(simulated_form)
