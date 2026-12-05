import globals
import select
from ResponseHandler import *

from Structs import *
from DatabaseHandler import *
from Utils import *
from cksum import *
from pathlib import Path

class RequestHandler:
    disconnect_status = False # To check when it's time to disconnect, happens after confirming a message
    pending_files = {}  # (client id, file name) -> {packet number: encrypted chunk}, until the file is complete
    def __init__(self, connection):
        self.connection = connection
        self.db = DatabaseHandler()
        self.db.create_tables()

    def dispatcher(self):
        #Handles the request based on the request code
        request_header = self.make_request_header()
        if (request_header.code == RequestCodes.Register.value):
            register_request = self.make_register_request()
            self.handle_register_request(register_request)
        elif (request_header.code == RequestCodes.SendKey.value):
            key_request = self.make_send_key_request()
            self.handle_send_key_request(key_request)
        elif (request_header.code == RequestCodes.Reconnect.value):
            reconnect_request = self.make_reconnect_request()
            self.handle_reconnect_request(request_header, reconnect_request)
        elif (request_header.code == RequestCodes.SendFile.value):
            file_request = self.make_send_file_request()
            self.handle_send_file_request(request_header, file_request)
        elif (request_header.code == RequestCodes.ValidCRC.value):
            crc_request = self.make_crc_request()
            self.crc_valid_request(request_header, crc_request)


        elif (request_header.code == RequestCodes.InvalidCRC.value):
             pass #nothing to send back as a response
        elif (request_header.code == RequestCodes.Invalid4CRC.value):
            self.crc_invalid4_request(request_header)

        else:
            print("Invalid request code!")
            response_header = ResponseHeader(VERSION, ResponseCodes.ServerFailed.value, 0)
            packed_response_header = response_header.pack()
            self.connection.send(packed_response_header)


    def handle_register_request(self, register_request):
        print("User want to register!")
        client_id = self.db.add_client(register_request.name)
        if (client_id == None):
            print("Error occurred while registering client!")
            response_header = ResponseHeader(VERSION, ResponseCodes.FailedRegister.value, 0)
            packed_response_header = response_header.pack()
            self.connection.send(packed_response_header)
            return
        register_header = send_confirm_register_header()
        register_response = confirm_register_response(client_id)
        self.connection.send(register_header)
        self.connection.send(register_response)
        print("Client registered successfully!")

    def handle_send_key_request(self, key_request):
        print("Client wants to send key!")
        client_id = self.db.get_client_id(key_request.name)
        print("Client ID: ", client_id)
        if (client_id == None):
            print("Client not found!")
            response_header = server_failed()
            self.connection.send(response_header)
            return
        public_key = key_request.public_key
        aes_key = generateAESKey()
        print("AES key: ", aes_key)
        encrypted_aes_key = encryptAESKey(public_key, aes_key)
        self.db.set_aes_key(client_id, aes_key)
        self.db.set_public_key(client_id, public_key)
        self.db.update_last_seen(client_id)
        aes_header, aes_response = send_aes_key_response(client_id, encrypted_aes_key)
        self.connection.send(aes_header)
        self.connection.send(aes_response)
        print("AES key sent successfully!")

    def handle_reconnect_request(self, request_header, reconnect_request):
        print("Client wants to reconnect!")
        client_id = self.db.get_client_id(reconnect_request.name)
        public_key = self.db.get_public_key(client_id) if client_id is not None else None
        if client_id is None or public_key is None:
            # The protocol denies a reconnect when the client is unknown or has no valid
            # public key, and the client must then register again. The response carries
            # a 16 byte client id, so answer with the known id, or with the id the client sent.
            print("Client not found or has no public key, reconnect denied!")
            self.connection.send(denied_reconnect_header())
            self.connection.send(denied_reconnect_response(client_id or request_header.client_id))
            return
        aes_key = generateAESKey()
        encrypted_aes_key = encryptAESKey(public_key, aes_key)
        self.db.set_aes_key(client_id, aes_key)
        self.db.update_last_seen(client_id)
        reconnect_header, reconnect_response = confirm_reconnect_response(client_id, encrypted_aes_key)
        self.connection.send(reconnect_header)
        self.connection.send(reconnect_response)
        print("Client reconnected successfully!")

    def handle_send_file_request(self, request_header, file_request):
        print("Client wants to send file!")
        client_id = request_header.client_id
        aes_key = self.db.get_aes_key(client_id)
        if (aes_key == None):
            print("AES key not found!")
            response_header = server_failed()
            self.connection.send(response_header)
            return
        # Keep only the file name, so a client cannot write outside its own folder
        # with a name like "../../something".
        file_name = os.path.basename(file_request.file_name.replace("\\", "/"))

        # The client sends the encrypted file in chunks, and each chunk arrives as its own
        # request (a new RequestHandler each time). The chunks are kept in a class level
        # dict until the last one arrives. The file is one AES-CBC message, so it can only
        # be decrypted after ALL chunks are joined, never chunk by chunk.
        pending_key = (client_id, file_name)
        if file_request.packet_number == 1:
            RequestHandler.pending_files.pop(pending_key, None)  # a new attempt starts clean
        chunks = RequestHandler.pending_files.setdefault(pending_key, {})
        chunks[file_request.packet_number] = file_request.message_content
        if len(chunks) < file_request.total_packets:
            return  # wait for the remaining chunks

        del RequestHandler.pending_files[pending_key]
        encrypted_content = b"".join(chunks[number] for number in sorted(chunks))
        try:
            decrypted_content = decrypt(encrypted_content, aes_key)
        except ValueError:
            # damaged or incomplete data: answer with an error and keep the server running
            print("Could not decrypt the file, the data is damaged")
            self.connection.send(server_failed())
            return

        path = os.path.join(Path().resolve(), f'SentFiles/{client_id}')
        file_path = os.path.join(path, file_name)
        os.makedirs(path, exist_ok=True)
        with open(file_path, 'wb') as file:
            file.write(decrypted_content)
        self.db.add_file(client_id, file_name, file_path, 0)
        self.db.update_last_seen(client_id)
        crc = readfile(file_name, client_id)
        valid_header, valid_response = valid_crc_response(client_id, len(encrypted_content), file_name, crc)  # protocol: size AFTER encryption
        self.connection.send(valid_header)
        self.connection.send(valid_response)
        print("File saved successfully!")



    def crc_valid_request(self, request_header, crc_request):
        client_id = request_header.client_id
        file_name = crc_request.file_name
        self.db.set_verified(client_id, file_name, 1)
        self.db.update_last_seen(client_id)
        confirm_header, confirm_response = confirm_message_response(client_id)
        self.disconnect_status = True
        self.connection.send(confirm_header)
        self.connection.send(confirm_response)
        print("CRC value is valid, file is verified, disconnecting client!")



    def crc_invalid4_request(self, request_header):
        client_id = request_header.client_id
        print("Invalid CRC value for the fourth time, disconnecting client!")
        confirm_header, confirm_response = confirm_message_response(client_id)
        self.disconnect_status = True
        self.connection.send(confirm_header)
        self.connection.send(confirm_response)


    def confirm_disconnect(self): # To check if it's time to disconnect
        return self.disconnect_status


    # Functions to pack and unpack structs: Didn't work in a separate file for me, so had to do it here
    def recv_exact(self, size):
        # recv(n) may return fewer than n bytes, especially for big chunks, so keep
        # reading until everything arrived. The sockets are non-blocking, so wait
        # (up to 5 seconds) when no data is ready yet.
        data = b""
        while len(data) < size:
            try:
                part = self.connection.recv(size - len(data))
            except BlockingIOError:
                select.select([self.connection], [], [], 5)
                continue
            if not part:
                break  # the client closed the connection
            data += part
        return data

    def make_request_header(self):
        header = self.recv_exact(HEADER_REQUEST_SIZE)
        if len(header) < HEADER_REQUEST_SIZE:
            # the client left (or sent a broken header): ConnectionHandler closes the socket
            raise ConnectionAbortedError("client closed the connection")
        unpacked_header = struct.unpack("<16sBHI", header)
        return RequestHeader(unpacked_header[0], unpacked_header[1], unpacked_header[2], unpacked_header[3])



    def make_register_request(self):
        name = self.recv_exact(MAX_NAME)
        unpacked_name = struct.unpack(f"<{MAX_NAME}s", name)
        return RegisterRequest(unpacked_name[0])

    def make_reconnect_request(self):
        name = self.recv_exact(MAX_NAME)
        unpacked_name = struct.unpack(f"<{MAX_NAME}s", name)
        return ReconnectRequest(unpacked_name[0])

    def make_send_key_request(self):
        key_request = self.recv_exact(PUBLIC_KEY_SIZE + MAX_NAME)
        name = struct.unpack(f"<{MAX_NAME}s", key_request[:MAX_NAME])
        public_key = struct.unpack(f"<{PUBLIC_KEY_SIZE}s", key_request[MAX_NAME:])
        return SendPublicKeyRequest(name[0], public_key[0])

    def make_send_file_request(self):
        send_file_request_no_content = self.recv_exact(FILE_SEND_SIZE_NO_CONTENT)
        unpacked_send_file_request_no_content = struct.unpack(f"<IIHH{MAX_FILENAME}s", send_file_request_no_content)
        content_size = unpacked_send_file_request_no_content[0]
        # Read the remaining content dynamically based on the content size
        content = self.recv_exact(content_size)
        return SendFileRequest(unpacked_send_file_request_no_content[0], unpacked_send_file_request_no_content[1],
                               unpacked_send_file_request_no_content[2], unpacked_send_file_request_no_content[3],
                               unpacked_send_file_request_no_content[4], content)

    def make_crc_request(self):
        file_name = self.recv_exact(MAX_FILENAME)
        unpacked_file_name = struct.unpack(f"<{MAX_FILENAME}s", file_name)
        return CRCRequest(unpacked_file_name[0])

