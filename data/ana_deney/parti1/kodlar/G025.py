def convert_to_int():
    """Continuously take an input from user and convert it to int within a try-except block"""
    while True:
        try:
            user_input = input("Enter an integer: ")
            return int(user_input)
        except ValueError:
            print("Invalid input. Please enter a valid integer.")
