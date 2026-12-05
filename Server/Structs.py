import struct
from enum import Enum
from globals import *

#Request structs:
class RequestCodes(Enum):
    Register = 1025
    SendKey = 1026
    Reconnect = 1027
    SendFile = 1028
    ValidCRC = 1029
    InvalidCRC = 1030
    Invalid4CRC = 1031

class RequestHeader:
    def __init__(self, client_id, version, code, payload_size):
        self.client_id = client_id.hex()
        self.version = version
        self.code = code
        self.payload_size = payload_size


class RegisterRequest:
    def __init__(self, name):
        self.name = name.decode('windows-1252').split('\0', 1)[0]


class ReconnectRequest:
    def __init__(self, name):
        self.name = name.decode('windows-1252').split('\0', 1)[0]


class SendPublicKeyRequest:
    def __init__(self, name, public_key):
        self.name = name.decode('windows-1252').split('\0', 1)[0]
        self.public_key = public_key


class SendFileRequest:
    def __init__(self, content_size, orig_file_size, packet_number, total_packets, file_name, message_content):
        self.content_size = content_size
        self.orig_file_size = orig_file_size
        self.packet_number = packet_number
        self.total_packets = total_packets
        self.file_name = file_name.decode('latin-1').split('\0', 1)[0]
        self.message_content = message_content


class CRCRequest:
    def __init__(self, file_name):
        self.file_name = file_name.decode('latin-1').split('\0', 1)[0]


#Response structs:
class ResponseCodes(Enum):
    SuccessRegister = 1600
    FailedRegister = 1601
    SendAESKey = 1602
    FileRecValidCRC = 1603
    ConfirmMessage = 1604
    ConfirmReconnect = 1605
    DeniedReconnect = 1606
    ServerFailed = 1607

class ResponseHeader:
    def __init__(self, version, code, payload_size):
        self.version = version
        self.code = code
        self.payload_size = payload_size
    def pack(self):
        return struct.pack("<BHI", self.version, self.code, self.payload_size)

class RegisterResponse:
    def __init__(self, client_id):
        self.client_id = client_id
    def pack(self):
        #return struct.pack(f'<{CLIENT_UUID_SIZE}s', self.client_id.encode('utf-8'))
        return struct.pack(f'<{CLIENT_UUID_SIZE}s', bytes.fromhex(self.client_id))

class SendAESKeyResponse: #Also used for reconnect confirmation
    def __init__(self, client_id, aes_key):
        self.client_id = client_id
        self.aes_key = aes_key
    def pack(self):
        # Encode client_id as bytes
        encoded_client_id = bytes.fromhex(self.client_id)
        # Pad client_id to CLIENT_UUID_SIZE bytes
        padded_client_id = encoded_client_id.ljust(CLIENT_UUID_SIZE, b'\x00')
        packed_data = struct.pack(f'<{CLIENT_UUID_SIZE}s{len(self.aes_key)}s', padded_client_id, self.aes_key)
        print("Packed Data before sending:", packed_data)
        return packed_data
        #return (struct.pack(f'<{CLIENT_UUID_SIZE}s', client_id_bytes) + struct.pack(f'<{len(self.aes_key)}s', self.aes_key))


class ValidCRCResponse:
    def __init__(self, client_id, content_size, file_name, crc):
        self.client_id = client_id
        self.content_size = content_size
        self.file_name = file_name.encode('latin-1')
        self.crc = crc
    def pack(self):
        return struct.pack(f'<{CLIENT_UUID_SIZE}sI{MAX_FILENAME}sI', bytes.fromhex(self.client_id), self.content_size, self.file_name, self.crc)


class ConfirmMessageResponse:
    def __init__(self, client_id):
        self.client_id = client_id
    def pack(self):
        return struct.pack(f'<{CLIENT_UUID_SIZE}s', bytes.fromhex(self.client_id))

class DeniedReconnectResponse:
    def __init__(self, client_id):
        self.client_id = client_id
    def pack(self):
        return struct.pack(f'<{CLIENT_UUID_SIZE}s', bytes.fromhex(self.client_id))











