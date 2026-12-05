import selectors
import socket






from RequestHandler import *

class ConnectionHandler:
    MAX_CONNECTIONS = 10
    def __init__(self, host, port):
        self.host = host
        self.port = port
        #self.server_socket = None
        self.sel = selectors.DefaultSelector()

    def start_server(self):
        # Create a socket
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(ConnectionHandler.MAX_CONNECTIONS)
        self.server_socket.setblocking(False)
        self.sel.register(self.server_socket, selectors.EVENT_READ, self.accept)
        print(f"Server listening on {self.port}")

    def accept(self, server_socket, mask):
        connection, address = server_socket.accept()
        print(f"Accepted connection from {address}")
        connection.setblocking(False)
        self.sel.register(connection, selectors.EVENT_READ, self.handle_data)


    def handle_data(self, connection, mask):
        req = RequestHandler(connection)
        try:
            print("Handling data...")
            req.dispatcher()
            if req.confirm_disconnect():
                self.close_client(connection)
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            self.close_client(connection)
        except Exception as error:
            # One bad request must never stop the server for everyone else:
            # report it, drop this client, and keep serving the others.
            print(f"Unexpected error, closing this client: {error!r}")
            self.close_client(connection)



    def run(self):
        while True:
            events = self.sel.select()
            for key, mask in events:
                callback = key.data
                callback(key.fileobj, mask)

    def send(self, conn, data):
        try:
            conn.send(data)
        except Exception as e:
            print(f"Error occurred while sending to connection: {e}")


    def close_client(self, socket):
        print("Closing client connection...")
        self.sel.unregister(socket)
        socket.close()
        print("Client connection closed")
