from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import unpad
import Crypto
import os
from globals import *

def getPort():
    try:
        with open(PORT_FILE_NAME, "r") as port_file:
            port = int(port_file.read())
            return port
    except FileNotFoundError:
        print("port.info not found. Using default port:", DEFAULT_PORT)
        return DEFAULT_PORT
    except ValueError:
        print("Invalid port number in port.info. Using default port:", DEFAULT_PORT)
        return DEFAULT_PORT





def generateAESKey():
    aes_key = Crypto.Random.get_random_bytes(32)
    return aes_key



def encryptAESKey(publicKey, aesKey):
    rsaKey = RSA.import_key(publicKey)
    cipher = PKCS1_OAEP.new(rsaKey)
    return cipher.encrypt(aesKey)


def decrypt(ciphertext, key):
    """Decrypt the whole encrypted file and return it as raw bytes.

    Returns bytes (not a decoded string) so that binary files survive the transfer.
    Raises ValueError if the data is damaged (wrong length or bad padding), and the
    caller decides how to answer the client.
    """
    cipher = AES.new(key, AES.MODE_CBC, iv=bytes(16))
    decrypted_bytes = cipher.decrypt(ciphertext)
    return unpad(decrypted_bytes, AES.block_size)


