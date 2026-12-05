#pragma once
#include <cstdint>
#include <string>
//constantes:
#define VERSION 3
#define MAX_NAME 255
#define MAX_FILENAME 255
#define PUBLIC_KEY_SIZE 160
#define CONTENT_SIZE 4
#define REQUEST_HEADER_SIZE 23
#define RESPONSE_HEADER_SIZE 7
#define CLIENT_UUID_SIZE 16
#define DEFAULT_PORT 1256
#define CHUNK_SIZE 1024
#define MAX_TRIES 4
#define AES_KEY_SIZE 32

//Files:
#define TRANSFER_FILE "transfer.info"
#define ME_INFO_FILE "me.info"
#define PRIVATE_KEY_FILE "priv.key"

#pragma pack(push, r1, 1)

//Request Structs and Codes:

struct RequestHeader {
	unsigned char client_uuid[CLIENT_UUID_SIZE] = { 0 };
	uint8_t version;
	uint16_t code;
	uint32_t payload_size;
};



enum RequestCode : uint16_t {
	Register = 1025,
	SendKey = 1026,
	Reconnect = 1027,
	SendFile = 1028,
	ValidCRC = 1029,
	InvalidCRC = 1030,
	Invalid4CRC = 1031
};

struct RegisterRequest {
	char name[MAX_NAME] = { 0 };
};

struct SendKeyRequest {
	char name[MAX_NAME] = { 0 };
	char public_key[PUBLIC_KEY_SIZE] = { 0 };
};

struct ReconnectRequest {
	char name[MAX_NAME] = { 0 };
};

struct SendFileRequest {
	uint32_t content_size;
	uint32_t orig_size;
	uint16_t packet_number;
	uint16_t total_packets;
	char filename[MAX_FILENAME] = { 0 };
	char content[CHUNK_SIZE] = { 0 };
};

struct ValidCRCRequest {
	char file_name[MAX_FILENAME] = {0};
};

struct InvalidCRCRequest {
	char file_name[MAX_FILENAME] = {0};
};

struct Invalid4CRCRequest {
	char file_name[MAX_FILENAME] = {0};
};

//Response Structs and Codes:

struct ResponseHeader {
	uint8_t version;
	uint16_t code;
	uint32_t payload_size;
};



enum ResponseCode : uint16_t {
	SuccessRegister = 1600,
	FailedRegister = 1601,
	SendAESKey = 1602,
	FileRecValidCRC = 1603,
	ConfirmMessage = 1604,
	ConfirmReconnect = 1605, //same table as 1602
	DeniedReconnect = 1606,
	ServerFailed = 1607
};


struct SuccessRegisterResponse {
	char client_uuid[CLIENT_UUID_SIZE];

};
#pragma pack(push, 1)
struct SendAESKeyResponse { //Also used for confirm reconnect
	unsigned char client_uuid[CLIENT_UUID_SIZE];
	std::string aes_key;
};
#pragma pack(pop)

struct FileValidCRCResponse {
	unsigned char client_uuid[CLIENT_UUID_SIZE];
	unsigned int content_size;
	char file_name[MAX_FILENAME];
	unsigned int crc;
};

struct ConfirmMessageResponse {
	unsigned char client_uuid[CLIENT_UUID_SIZE];
};


struct DeniedReconnectResponse {
	unsigned char client_uuid[CLIENT_UUID_SIZE];
};
#pragma pack(pop, r1)