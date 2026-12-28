from socket import socket


def echoServer(port):
    """Create a socket server that echos back the message sent."""
    with socket() as server:
        server.bind(("", port))
        server.listen()
        conn, addr = server.accept()
        with conn:
            while True:
                data = conn.recv(1024)
                if not data:
                    break
                conn.sendall(data)
