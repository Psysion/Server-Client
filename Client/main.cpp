#include <iostream>
#include <string>
#include <boost/asio.hpp>
#include <boost/crc.hpp>
#include "TransferFileHandler.h"
#include "Utils.h"
#include "FileTransferHandler.h"
#include "RequestHandler.h"
#include "ResponseHandler.h"
#include "RSAWrapper.h"
#include "AESWrapper.h"
#include "Globals.h"

using boost::asio::ip::tcp;

void makeRequestHeader(RequestHeader *header, uint8_t version, uint16_t code, uint32_t payload_size, unsigned char &client_uuid);
void runClient(boost::asio::ip::tcp::socket &s, TransferFileHandler &file);
void closeConnection(boost::asio::ip::tcp::socket &s);

void makeRequestHeader(RequestHeader *header, uint8_t version, uint16_t code, uint32_t payload_size, unsigned char *client_uuid)
{
	std::memcpy(header->client_uuid, client_uuid, CLIENT_UUID_SIZE);
	header->version = VERSION;
	header->code = code;
	header->payload_size = payload_size;
}

void closeConnection(boost::asio::ip::tcp::socket &s)
{
	boost::system::error_code ec;
	s.close();
	if (ec)
	{
		std::cerr << "Error closing connection: " << ec.message() << std::endl;
	}
	else
	{
		std::cout << "Connection closed successfully!" << std::endl;
	}
}

int main()
{
	TransferFileHandler transfer_file = TransferFileHandler();
	// connectection
	boost::asio::io_context io_context;
	boost::asio::ip::tcp::socket s(io_context);
	boost::asio::ip::tcp::resolver resolver(io_context);
	boost::asio::connect(s, resolver.resolve(transfer_file.getIp(), transfer_file.getPort()));
	runClient(s, transfer_file);
	return 0;
}

void runClient(boost::asio::ip::tcp::socket &s, TransferFileHandler &file)
{
	bool isConneceted = false;
	Utils utils;
	MeInfoHandler me_info;
	PrivFileHandler priv_file;
	std::string public_key;
	std::string private_key;
	std::string encrypted_public_key;
	std::string filePath = file.getFilePath();
	unsigned char client_uuid[CLIENT_UUID_SIZE] = {'A'};
	try
	{
		RequestHeader *request_header = new RequestHeader;
		// Attempt registration or reconnection until connected
		while (!isConneceted)
		{
			if (!Utils::doesMeInfoExist())
			{ // Need to register if me info doesn't exist
				makeRequestHeader(request_header, VERSION, Register, MAX_NAME, client_uuid);
				std::cout << "Registering..." << std::endl;
				RequestHandler::requestRegistration(request_header, file.getClientName(), s);
				unsigned char *temp_uuid = ResponseHandler::successRegister(s);
				if (temp_uuid == NULL)
				{
					std::cerr << "Failed to register" << std::endl;
					delete request_header; // Free memory allocated for request_header
					break;
				}
				memcpy_s(client_uuid, CLIENT_UUID_SIZE, temp_uuid, CLIENT_UUID_SIZE);
				delete temp_uuid;
				std::cout << "Registration successful!" << std::endl;
				utils.generateKeys();
				public_key = utils.getPublicKey();
				private_key = utils.getPrivateKey();
				std::cout << "Client sends public key..." << std::endl;
				RequestHeader *request_header_key = new RequestHeader;
				makeRequestHeader(request_header_key, VERSION, SendKey, MAX_NAME + PUBLIC_KEY_SIZE, client_uuid);
				RequestHandler::sendPublicKey(request_header_key, file.getClientName(), public_key, s);
				if (!ResponseHandler::sentKeySuccess(s, utils))
				{
					std::cerr << "Failed to send public key" << std::endl;
					delete request_header_key; // Free memory allocated for request_header_key
					return;					   // Exit the function if sending public key fails
				}
				me_info.createMeInfoFile(file.getClientName(), client_uuid, private_key);
				priv_file.createPrivFile(private_key);
				isConneceted = true;
				delete request_header_key; // Free memory allocated for request_header_key
			}
			else
			{
				// RECONNECT now!
				std::cout << "Reconnecting..." << std::endl;
				me_info.loadMeFile(); // Load client information from me.info file
				memcpy_s(client_uuid, CLIENT_UUID_SIZE, me_info.getUuid(), CLIENT_UUID_SIZE);
				private_key = me_info.getPrivKey();
				utils.setPrivateKey(private_key);
				RequestHeader *request_header_reconnect = new RequestHeader;
				makeRequestHeader(request_header_reconnect, VERSION, Reconnect, MAX_NAME, me_info.getUuid());
				RequestHandler::reconnectRequest(request_header_reconnect, s, me_info.getClientName());
				if (!ResponseHandler::reconnectSuccess(s, utils))
				{
					std::cout << "Failed to reconnect, need to register again!" << std::endl;
					me_info.removeMeInfoFile(); // Remove me.info file to trigger registration next time
				}
				else
				{
					isConneceted = true; // Reconnection successful, set isConnected flag to true
				}
				delete request_header_reconnect;
			}
		}

		bool fileVerified = false;
		for (size_t attempt = 1; attempt <= MAX_TRIES && !fileVerified; ++attempt)
		{
			RequestHeader *request_header_send_file = new RequestHeader;
			makeRequestHeader(request_header_send_file, VERSION, SendFile, 0, client_uuid);
			RequestHandler::sendFile(request_header_send_file, filePath, s, utils);
			if (ResponseHandler::compareCRC(s, filePath))
			{
				RequestHeader *request_header_validcrc = new RequestHeader;
				makeRequestHeader(request_header_validcrc, VERSION, ValidCRC, MAX_FILENAME, client_uuid);
				RequestHandler::validCRC(request_header_validcrc, s, filePath);
				ResponseHandler::confirmMessage(s);
				std::cout << "File sent successfully! The file is verified!" << std::endl;
				std::cout << "Client process done!" << std::endl;
				delete request_header_validcrc;
				fileVerified = true;
			}
			else if (attempt < MAX_TRIES)
			{
				// 1030 only when another attempt follows; after the last failure only 1031 is sent
				std::cout << "File transfer failed, trying again..." << std::endl;
				RequestHeader request_header_invalidcrc;
				makeRequestHeader(&request_header_invalidcrc, VERSION, InvalidCRC, MAX_FILENAME, client_uuid);
				RequestHandler::invalidCRC(&request_header_invalidcrc, s, filePath);
			}
			delete request_header_send_file;
		}
		if (!fileVerified)
		{
			RequestHeader request_header_invalid4crc;
			makeRequestHeader(&request_header_invalid4crc, VERSION, Invalid4CRC, MAX_FILENAME, client_uuid);
			RequestHandler::invalid4CRC(&request_header_invalid4crc, s, filePath);
			ResponseHandler::confirmMessage(s);
			std::cerr << "Fatal error: failed to send the file after " << MAX_TRIES << " tries" << std::endl;
		}
		closeConnection(s);
	}
	catch (std::exception &e)
	{
		std::cerr << "Exception: " << e.what() << std::endl;
	}
}
