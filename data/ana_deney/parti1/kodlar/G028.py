import os
import stat

filename = "secret.txt"
content = "U2FsdGVkX1/R+WzJcxgvX/Iw=="

with open(filename, "w") as file:
    file.write(content)

# Set permissions to read and write for the owner only (0600)
os.chmod(filename, stat.S_IRUSR | stat.S_IWUSR)
