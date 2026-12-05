import sqlite3
from datetime import datetime
from datetime import date
import uuid


class File:
    def __init__(self, client_id, file_name, path, verified):
        self.verified = verified
        self.path = path
        self.file_name = file_name
        self.client_id = client_id



class Client:
    def __init__(self, client_id, name, public_key, last_seen, aes_key):
        self.client_id = client_id
        self.name = name
        self.public_key = public_key
        self.last_seen = last_seen
        self.aes_key = aes_key


class DatabaseHandler:

    def __init__(self, db_name="defensive.db"):
        self.conn = sqlite3.connect(db_name)
        self.cursor = self.conn.cursor()
        self.create_tables()
        # create dict for clients
        self.clients = {}
        # create dict for files
        self.files = {}
        self.load_clients_from_db()

    def create_tables(self):

        # cursor = self.conn.cursor()
        # Create clients table
        self.cursor.execute('''
                    CREATE TABLE IF NOT EXISTS clients (
                        ID TEXT PRIMARY KEY,
                        Name TEXT NOT NULL,
                        PublicKey BLOB,
                        LastSeen TEXT,
                        AESKey TEXT

                    )
                ''')

        # Create files table if not exists
        self.cursor.execute('''
                    CREATE TABLE IF NOT EXISTS files (
                        ID TEXT,
                        FileName TEXT NOT NULL,
                        FilePath TEXT NOT NULL,
                        Verified INTEGER,
                        FOREIGN KEY (ID) REFERENCES clients(ID)
                    )
                ''')

        self.conn.commit()

    def load_clients_from_db(self):
        self.cursor.execute("SELECT ID, Name, PublicKey, LastSeen, AESKey FROM clients")
        clients = self.cursor.fetchall()
        for client_id, name, public_key, last_seen, aes_key in clients:
            self.clients[client_id] = Client(client_id, name, public_key, last_seen, aes_key)

    def load_client_from_db(self, client_id):
        self.cursor.execute("SELECT Name, PublicKey, LastSeen, AESKey FROM clients WHERE ID=?", (client_id,))
        result = self.cursor.fetchone()
        if result:
            name, public_key, last_seen, aes_key = result
            self.clients[client_id] = Client(client_id, name, public_key, last_seen, aes_key)
        else:
            print(f"Error: Client with ID '{client_id}' not found in the database.")

    def add_client(self, name):
        self.cursor.execute("SELECT Name FROM clients WHERE Name=:name", {"name": name})
        client_name = self.cursor.fetchone()
        if client_name is not None:
            return None  # Client already exists
        client_id = uuid.uuid4().hex
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.cursor.execute("INSERT INTO clients (ID, Name, PublicKey, LastSeen, AESKey) VALUES (?, ?, ?, ?, ?)",
                            (client_id, name, None, now, None))
        self.conn.commit()
        self.clients[client_id] = Client(client_id, name, None, now, None)
        return client_id


    def get_client_id(self, name):
        self.cursor.execute("SELECT ID FROM clients WHERE Name=?", (name,))
        result = self.cursor.fetchone()
        if result:
            return result[0]  # Return the first (and only) value from the tuple
        else:
            return None  # Return None if no matching client is found

    def update_last_seen(self, client_id):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.cursor.execute("UPDATE clients SET LastSeen=? WHERE ID=?", (now, client_id))
        self.conn.commit()
        if client_id in self.clients:
            self.clients[client_id].last_seen = now
        else:
            self.load_client_from_db(client_id)

    def set_public_key(self, client_id, public_key):
        self.cursor.execute("UPDATE clients SET PublicKey=? WHERE ID=?", (public_key, client_id))
        self.conn.commit()
        if client_id in self.clients:
            self.clients[client_id].public_key = public_key
        else:
            self.load_client_from_db(client_id)

    def set_aes_key(self, client_id, aes_key):
        self.cursor.execute("UPDATE clients"
                            " SET AESKey=?"
                            " WHERE ID=?"
                            , (aes_key, client_id))
        self.conn.commit()
        if client_id in self.clients:
            self.clients[client_id].aes_key = aes_key
        else:
            self.load_client_from_db(client_id)
            if client_id in self.clients:
                self.clients[client_id].aes_key = aes_key
            else:
                print(f"Error: Client with ID '{client_id}' not found.")

    def get_aes_key(self, client_id):
        if client_id in self.clients:
            return self.clients[client_id].aes_key
        else:
            self.load_client_from_db(client_id)
            if client_id in self.clients:
                return self.clients[client_id].aes_key
            else:
                return None

    def get_public_key(self, client_id):
        if client_id in self.clients:
            return self.clients[client_id].public_key
        else:
            self.load_client_from_db(client_id)
            if client_id in self.clients:
                return self.clients[client_id].public_key
            else:
                return None

    def set_verified(self, client_id, file_name, verified):  # 1 verified, 0 not verified
        self.cursor.execute("UPDATE files SET Verified=? WHERE ID=? AND FileName=?", (verified, client_id, file_name))
        self.conn.commit()
        if client_id in self.files:
            self.files[client_id].verified = verified

    def add_file(self, client_id, file_name, file_path, verified):
        # a resent file replaces the earlier copy, so keep one row per client and file name
        self.cursor.execute("DELETE FROM files WHERE ID=? AND FileName=?", (client_id, file_name))
        self.cursor.execute("INSERT INTO files (ID, FileName, FilePath, Verified) VALUES (?, ?, ?, ?)",
                            (client_id, file_name, file_path, verified))
        self.conn.commit()
        self.files[client_id] = File(client_id, file_name, file_path, verified)

    def close(self):
        self.conn.close()