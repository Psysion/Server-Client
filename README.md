# Secure Client-Server File Transfer

A client and a server that talk over TCP and move a file with hybrid encryption.
The client is written in C++ and the server in Python. A client registers once, swaps keys with the server, and then sends a file that the server decrypts, stores, and verifies with a CRC checksum.

Built as a university assignment (Maman 15, The Open University of Israel).

## What it does

* **Registration and reconnect.** A new client registers with a name and gets a unique 16 byte ID. The ID, name and private key are saved locally, so the next run reconnects without registering again.
* **Hybrid encryption.** The client creates an RSA key pair and sends the public key. The server creates a random 256 bit AES key and sends it back encrypted with that public key. The file itself is encrypted with AES.
* **Integrity check.** After storing the file, the server sends back its CRC (the POSIX `cksum` algorithm). The client compares it with its own CRC of the original file and answers "valid" or "invalid". On a mismatch the client sends the file again.
* **Persistence.** The server keeps clients and files in a SQLite database and stores received files per client.
* **Own binary protocol.** Fixed size headers and packed structs, handled on both sides.

## How it works

```mermaid
sequenceDiagram
    participant C as Client (C++)
    participant S as Server (Python)
    C->>S: Register (1025) with name
    S-->>C: Success (1600) with client ID
    C->>S: Send public key (1026)
    S-->>C: AES key encrypted with the public key (1602)
    C->>S: File in encrypted chunks (1028)
    S-->>C: CRC of the stored file (1603)
    C->>S: CRC valid (1029)
    S-->>C: Confirm and disconnect (1604)
```

A client that already has a `me.info` file sends a reconnect request (1027). The server answers with a fresh AES key encrypted with the public key it stored earlier (1605), or denies the request (1606) if the name is unknown or no public key is stored for it.

### Protocol

All numbers are little endian.

|Part|Size|Content|
|-|-|-|
|Request header|23 bytes|client ID (16), version (1), request code (2), payload size (4)|
|Response header|7 bytes|version (1), response code (2), payload size (4)|

|Request|Code||Response|Code|
|-|-|-|-|-|
|Register|1025||Register success|1600|
|Send public key|1026||Register failed|1601|
|Reconnect|1027||AES key|1602|
|Send file chunk|1028||File received, CRC|1603|
|CRC valid|1029||Confirm message|1604|
|CRC invalid, retry|1030||Reconnect confirmed|1605|
|CRC invalid, final|1031||Reconnect denied|1606|
||||Server error|1607|

## Project structure

```
Client/                  C++ client
  Main.cpp               connection flow: register or reconnect, send file, verify CRC
  RequestHandler.\*       builds and sends every request
  ResponseHandler.\*      reads and checks every response
  TransferFileHandler.\*  reads transfer.info and the file to send
  MeInfoHandler.\*        reads and writes me.info (name, ID, private key)
  PrivFileHandler.\*      writes priv.key
  RSAWrapper.\*           RSA with OAEP (Crypto++)
  AESWrapper.\*           AES-CBC (Crypto++)
  Base64Wrapper.\*        Base64 for key storage
  cksum\_new.\*            CRC (POSIX cksum)
  Globals.h              constants, codes and packed request/response structs
Server/                  Python server
  main.py                entry point
  ConnectionHandler.py   non-blocking sockets with selectors
  RequestHandler.py      dispatches each request code
  ResponseHandler.py     builds responses
  Structs.py             request and response structures
  DatabaseHandler.py     SQLite storage for clients and files
  Utils.py               port file, AES key generation, RSA and AES helpers
  cksum.py               CRC (POSIX cksum)
  globals.py             constants
  tests/test\_protocol.py end-to-end tests that talk to the real server
```

## Run it

### Server

Requires Python 3 and PyCryptodome.

```
pip install pycryptodome
cd Server
python main.py
```

The server reads its port from `port.info` and uses 1234 if the file is missing. It listens on `127.0.0.1`. It creates `defensive.db` on the first run and saves received files under `SentFiles/<client id>/`.

### Client

Windows with Visual Studio (MSVC, C++17). The code uses Boost (Asio and CRC) and Crypto++, so add both to the project include paths and link the Crypto++ library.

Create a `transfer.info` file next to the executable with three lines:

```
127.0.0.1:1234
YourName
C:\\path\\to\\file.txt
```

Run the client. On the first run it registers and writes `me.info` and `priv.key`. These contain the private key and must never be committed or shared.

## Tests

The server has end-to-end tests. They start the real server in a temporary folder and act as a client that speaks the binary protocol, so the C++ client is not needed.

```
cd Server
python -m unittest discover -s tests -v
```

They cover registration, the RSA and AES key exchange, small and multi-chunk files, binary files, the case where the last chunk is empty, a client that disconnects, damaged data, a file name that tries to leave the client folder (`../`), the reconnect flow (accepted and denied), and the size field of the CRC response.

Run against the first version of the server, six of the first nine tests failed. For example, it decrypted only the last chunk of a larger file, and it stopped when a client left without sending anything. Three more tests were added later for the reconnect flow and the CRC response. These problems were fixed in the server, and all twelve tests pass now.

## Building the client

The client targets Windows and MSVC (it uses `strncpy_s`, `memcpy_s` and `_rdrand32_step`). It needs Boost (Asio, CRC, Algorithm) and Crypto++. `Client/CMakeLists.txt` and `Client/vcpkg.json` describe the build. With vcpkg and the Visual Studio Build Tools installed, configure CMake with the vcpkg toolchain file and build the `client` target. Run `client.exe` from a folder that contains `transfer.info`. The old Visual Studio project files in `Client/` are not up to date.

## Known limitations and next steps

This was built to learn the protocol and the cryptography, not to be production software. These are the points I would still improve:

* **Fixed IV.** AES-CBC uses an all-zero IV. A random IV sent with each file would be correct.
* **Key size.** RSA uses 1024 bits. Today 2048 bits or more is the minimum.
* **No transport security.** Data is encrypted at the application level, but an attacker who can sit between client and server can still tamper with or replay messages. Wrapping the connection in TLS would solve this.
* **No rate limiting.** A client can flood the server with requests or files. Limiting requests and stored files per client would reduce this.
* **Memory use.** The server keeps the chunks of a file in memory until the file is complete, with no size limit.
* **Private key on disk.** `me.info` stores the private key in plain text.

## Credits

The Crypto++ wrapper classes (`AESWrapper`, `RSAWrapper`, `Base64Wrapper`) and the `cksum` implementation were provided by the course. The protocol design comes from the assignment.

## Tech

C++17, Boost.Asio, Boost.CRC, Crypto++, Python 3, PyCryptodome, SQLite, TCP sockets.

## Author

Alon Yudis. [GitHub](https://github.com/Psysion) | [LinkedIn](https://www.linkedin.com/in/alon-yudis-56b65a154/)

