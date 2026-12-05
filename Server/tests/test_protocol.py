"""End-to-end tests for the Python server.

The tests start the real server in a temporary folder, then act as a client that
speaks the binary protocol (register, key exchange, encrypted file transfer, CRC).
The C++ client is not needed.

Run from the Server folder:
    python -m unittest discover -s tests -v

Needs: pip install pycryptodome
"""
import os
import random
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Util import asn1
from Crypto.Util.Padding import pad

SERVER_DIR = os.environ.get(
    "SERVER_DIR", os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
)
sys.path.insert(0, SERVER_DIR)
from cksum import memcrc  # the same CRC the server uses

VERSION = 3
CHUNK = 1024
REGISTER, SEND_KEY, RECONNECT, SEND_FILE, VALID_CRC = 1025, 1026, 1027, 1028, 1029
CONFIRM_RECONNECT, DENIED_RECONNECT = 1605, 1606
OK_REGISTER, FAILED_REGISTER, AES_KEY, CRC_RESPONSE, CONFIRM, SERVER_FAILED = (
    1600, 1601, 1602, 1603, 1604, 1607,
)


def request_header(client_id, code, payload_size):
    return struct.pack("<16sBHI", client_id, VERSION, code, payload_size)


def read_response(sock):
    header = recv_exact(sock, 7)
    _version, code, size = struct.unpack("<BHI", header)
    return code, recv_exact(sock, size)


def recv_exact(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise ConnectionError("server closed the connection")
        data += part
    return data


def padded_name(name):
    return name.encode().ljust(255, b"\0")


def public_key_160(key):
    """Public key in the 160 byte DER form the protocol expects (no NULL parameter)."""
    body = asn1.DerSequence([int(key.n), int(key.e)]).encode()
    algorithm = asn1.DerSequence([asn1.DerObjectId("1.2.840.113549.1.1.1")]).encode()
    der = asn1.DerSequence([algorithm, asn1.DerBitString(body).encode()]).encode()
    assert len(der) == 160, len(der)
    return der


class ServerTestCase(unittest.TestCase):
    @classmethod
    def start_server(cls):
        cls.workdir = tempfile.TemporaryDirectory()
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            cls.port = probe.getsockname()[1]
        with open(os.path.join(cls.workdir.name, "port.info"), "w") as f:
            f.write(str(cls.port))
        cls.log = open(os.path.join(cls.workdir.name, "server.log"), "w")
        env = dict(os.environ, PYTHONUNBUFFERED="1")
        cls.server = subprocess.Popen(
            [sys.executable, os.path.join(SERVER_DIR, "main.py")],
            cwd=cls.workdir.name, stdout=cls.log, stderr=subprocess.STDOUT, env=env,
        )
        # wait for the "Server listening" line instead of connecting, so the probe
        # itself does not count as a client
        log_path = os.path.join(cls.workdir.name, "server.log")
        for _ in range(100):
            with open(log_path) as f:
                if "Server listening" in f.read():
                    break
            time.sleep(0.1)
        cls.counter = 0

    @classmethod
    def stop_server(cls):
        cls.server.kill()
        cls.server.wait()
        cls.log.close()
        cls.workdir.cleanup()

    def setUp(self):
        # a fresh server for every test, so one crash cannot hide the other results
        self.start_server()
        self.addCleanup(self.stop_server)

    # helpers -----------------------------------------------------------------
    def connect(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.addCleanup(sock.close)
        return sock

    def new_name(self):
        type(self).counter += 1
        return f"client{self.counter}"

    def register_and_get_key(self):
        """Register a new client and finish the key exchange. Returns (sock, id, name, aes_key)."""
        name = self.new_name()
        sock = self.connect()
        sock.sendall(request_header(b"A" * 16, REGISTER, 255) + padded_name(name))
        code, payload = read_response(sock)
        self.assertEqual(code, OK_REGISTER)
        client_id = payload[:16]
        rsa = RSA.generate(1024)
        sock.sendall(
            request_header(client_id, SEND_KEY, 255 + 160)
            + padded_name(name) + public_key_160(rsa)
        )
        code, payload = read_response(sock)
        self.assertEqual(code, AES_KEY)
        aes_key = PKCS1_OAEP.new(rsa).decrypt(payload[16:])
        return sock, client_id, name, aes_key

    def send_file(self, sock, client_id, aes_key, file_name, data):
        encrypted = AES.new(aes_key, AES.MODE_CBC, iv=bytes(16)).encrypt(pad(data, 16))
        # same chunking rule as the C++ client
        total = len(encrypted) // CHUNK + 1
        for i in range(total):
            chunk = encrypted[i * CHUNK:(i + 1) * CHUNK]
            body = struct.pack("<IIHH255s", len(chunk), len(data), i + 1, total,
                               file_name.encode()) + chunk
            sock.sendall(request_header(client_id, SEND_FILE, len(body)) + body)

    def transfer_and_verify(self, data):
        sock, client_id, _name, aes_key = self.register_and_get_key()
        file_name = "file.bin"
        self.send_file(sock, client_id, aes_key, file_name, data)
        code, payload = read_response(sock)
        self.assertEqual(code, CRC_RESPONSE)
        # protocol: the 1603 response carries the file size AFTER encryption
        encrypted_size = (len(data) // 16 + 1) * 16
        self.assertEqual(struct.unpack("<I", payload[16:20])[0], encrypted_size)
        server_crc = struct.unpack("<I", payload[-4:])[0]
        self.assertEqual(server_crc, memcrc(data), "CRC from the server differs from the original")
        sock.sendall(request_header(client_id, VALID_CRC, 255) + padded_name(file_name))
        code, _ = read_response(sock)
        self.assertEqual(code, CONFIRM)
        stored = os.path.join(self.workdir.name, "SentFiles", client_id.hex(), file_name)
        with open(stored, "rb") as f:
            self.assertEqual(f.read(), data, "stored file differs from the original")

    # tests -------------------------------------------------------------------
    def test_key_exchange_returns_256_bit_aes_key(self):
        _sock, _id, _name, aes_key = self.register_and_get_key()
        self.assertEqual(len(aes_key), 32)

    def test_duplicate_name_is_rejected(self):
        _sock, _id, name, _key = self.register_and_get_key()
        other = self.connect()
        other.sendall(request_header(b"A" * 16, REGISTER, 255) + padded_name(name))
        code, _ = read_response(other)
        self.assertEqual(code, FAILED_REGISTER)

    def test_small_text_file(self):
        self.transfer_and_verify(b"hello from the test client\n")

    def test_multi_chunk_text_file(self):
        self.transfer_and_verify(b"0123456789abcdef\n" * 300)  # about 5 KB, several chunks

    def test_binary_file(self):
        rng = random.Random(1)
        self.transfer_and_verify(bytes(rng.getrandbits(8) for _ in range(20000)))

    def test_encrypted_size_is_exact_multiple_of_chunk(self):
        # 1008 bytes + padding = 1024 bytes of ciphertext, so the last chunk is empty
        self.transfer_and_verify(b"x" * 1008)

    def test_corrupted_data_does_not_crash_the_server(self):
        sock, client_id, _name, _key = self.register_and_get_key()
        garbage = bytes(range(32))
        body = struct.pack("<IIHH255s", len(garbage), 32, 1, 1, b"bad.bin") + garbage
        sock.sendall(request_header(client_id, SEND_FILE, len(body)) + body)
        code, _ = read_response(sock)
        self.assertEqual(code, SERVER_FAILED)
        # the server must still serve other clients
        self.register_and_get_key()

    def test_client_that_disconnects_does_not_crash_the_server(self):
        quitter = self.connect()
        quitter.close()  # connects and leaves without sending anything
        time.sleep(0.3)
        self.register_and_get_key()  # the server must still answer

    def test_file_name_cannot_escape_the_client_folder(self):
        sock, client_id, _name, aes_key = self.register_and_get_key()
        self.send_file(sock, client_id, aes_key, "../escape.bin", b"data")
        code, _ = read_response(sock)
        self.assertEqual(code, CRC_RESPONSE)
        sent_root = os.path.join(self.workdir.name, "SentFiles")
        self.assertFalse(os.path.exists(os.path.join(sent_root, "escape.bin")),
                         "file was written outside the client folder")
        self.assertTrue(os.path.exists(os.path.join(sent_root, client_id.hex(), "escape.bin")))

    def test_reconnect_of_known_client_returns_new_aes_key(self):
        _sock, client_id, name, _key = self.register_and_get_key()
        other = self.connect()
        other.sendall(request_header(client_id, RECONNECT, 255) + padded_name(name))
        code, payload = read_response(other)
        self.assertEqual(code, CONFIRM_RECONNECT)
        self.assertEqual(payload[:16], client_id)
        self.assertEqual(len(payload), 16 + 128)  # id + AES key encrypted with RSA-1024

    def test_reconnect_of_unknown_client_is_denied_with_client_id(self):
        sock = self.connect()
        unknown_id = bytes(range(16))
        sock.sendall(request_header(unknown_id, RECONNECT, 255) + padded_name("nobody"))
        code, payload = read_response(sock)
        self.assertEqual(code, DENIED_RECONNECT)
        self.assertEqual(len(payload), 16)  # the header size must match what is really sent

    def test_reconnect_without_public_key_is_denied(self):
        name = self.new_name()
        sock = self.connect()
        sock.sendall(request_header(b"A" * 16, REGISTER, 255) + padded_name(name))
        code, payload = read_response(sock)
        self.assertEqual(code, OK_REGISTER)
        client_id = payload[:16]
        sock.sendall(request_header(client_id, RECONNECT, 255) + padded_name(name))
        code, payload = read_response(sock)  # registered, but never sent a key
        self.assertEqual(code, DENIED_RECONNECT)
        self.assertEqual(payload, client_id)


if __name__ == "__main__":
    unittest.main(verbosity=2)
