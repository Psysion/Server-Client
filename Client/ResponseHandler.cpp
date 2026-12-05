#include "ResponseHandler.h"
#include <vector>

// ctor
ResponseHandler::ResponseHandler()
{
}

// dtor
ResponseHandler::~ResponseHandler()
{
}

unsigned char *ResponseHandler::successRegister(boost::asio::ip::tcp::socket &s)
{
	ResponseHeader *responseHeader = new ResponseHeader;
	FileTransferHandler::readFromServer(responseHeader, RESPONSE_HEADER_SIZE, s);
	if (responseHeader->code == FailedRegister)
	{
		return 0;
	}
	if (responseHeader->code != SuccessRegister)
	{
		return 0;
	}
	if (responseHeader->payload_size != CLIENT_UUID_SIZE)
	{
		return 0;
	}
	SuccessRegisterResponse *successResponse = new SuccessRegisterResponse;
	FileTransferHandler::readFromServer(successResponse, CLIENT_UUID_SIZE, s);
	unsigned char *client_id = new unsigned char[CLIENT_UUID_SIZE];
	memcpy_s(client_id, CLIENT_UUID_SIZE, successResponse->client_uuid, CLIENT_UUID_SIZE);

	delete responseHeader;
	delete successResponse;
	return client_id;
}

bool ResponseHandler::sentKeySuccess(boost::asio::ip::tcp::socket &s, Utils &utils)
{
	ResponseHeader *responseHeader = new ResponseHeader;
	try
	{
		FileTransferHandler::readFromServer(responseHeader, RESPONSE_HEADER_SIZE, s);
		if (responseHeader->code != SendAESKey)
		{
			delete responseHeader;
			return false;
		}

		auto payload_size = responseHeader->payload_size;
		auto payload_size_without_uuid = payload_size - CLIENT_UUID_SIZE;
		SendAESKeyResponse *sendKeyResponse = new SendAESKeyResponse;
		// Read data from the server into sendKeyResponse
		FileTransferHandler::readDynamicFromServer(sendKeyResponse->client_uuid, s, CLIENT_UUID_SIZE);
		auto aes_key = new char[payload_size_without_uuid];
		FileTransferHandler::readDynamicFromServer(aes_key, s, payload_size_without_uuid);
		sendKeyResponse->aes_key = std::string(aes_key, payload_size_without_uuid);
		// Check if sendKeyResponse is not null
		if (sendKeyResponse)
		{
			// Verify that aes_key data has the expected size
			if (sendKeyResponse->aes_key.size() == payload_size_without_uuid)
			{
				std::string aes_key_str(sendKeyResponse->aes_key);
				utils.setAESKey(aes_key_str);
				// Cleanup allocated memory
				delete responseHeader;
				delete sendKeyResponse;
				return true;
			}
			else
			{
				// Handle error: aes_key data has incorrect size
				delete responseHeader;
				delete sendKeyResponse;
				throw std::runtime_error("AES key data has incorrect size.");
			}
		}
		else
		{
			// Handle error: sendKeyResponse is null
			delete responseHeader;
			throw std::runtime_error("Error: sendKeyResponse is null.");
		}
	}
	catch (const std::exception &e)
	{
		// Handle any exceptions
		std::cerr << "Exception occurred: " << e.what() << std::endl;

		// Cleanup allocated memory
		delete responseHeader;

		return false;
	}
}

bool ResponseHandler::reconnectSuccess(boost::asio::ip::tcp::socket &s, Utils &utils)
{
	ResponseHeader *responseHeader = new ResponseHeader;
	try
	{
		FileTransferHandler::readFromServer(responseHeader, RESPONSE_HEADER_SIZE, s);
		if (responseHeader->code == DeniedReconnect)
		{
			std::vector<unsigned char> skipped(responseHeader->payload_size);
			FileTransferHandler::readDynamicFromServer(skipped.data(), s, skipped.size());
			delete responseHeader;
			return false;
		}
		if (responseHeader->code != ConfirmReconnect)
		{
			delete responseHeader;
			return false;
		}

		auto payload_size = responseHeader->payload_size;
		auto payload_size_without_uuid = payload_size - CLIENT_UUID_SIZE; // size of aes key
		SendAESKeyResponse *sendKeyResponse = new SendAESKeyResponse;	  // Same table for 1602 and 1605 so we can use the same struct
		// Read data from the server into sendKeyResponse
		FileTransferHandler::readDynamicFromServer(sendKeyResponse->client_uuid, s, CLIENT_UUID_SIZE);
		auto aes_key = new char[payload_size_without_uuid];
		FileTransferHandler::readDynamicFromServer(aes_key, s, payload_size_without_uuid);
		sendKeyResponse->aes_key = std::string(aes_key, payload_size_without_uuid);
		// Check if sendKeyResponse is not null
		if (sendKeyResponse)
		{
			// Verify that aes_key data has the expected size
			if (sendKeyResponse->aes_key.size() == payload_size_without_uuid)
			{
				std::string aes_key_str(sendKeyResponse->aes_key);
				utils.setAESKey(aes_key_str);
				// Cleanup allocated memory
				delete responseHeader;
				delete sendKeyResponse;
				return true;
			}
			else
			{
				// Handle error: aes_key data has incorrect size
				delete responseHeader;
				delete sendKeyResponse;
				throw std::runtime_error("AES key data has incorrect size.");
			}
		}
		else
		{
			// Handle error: sendKeyResponse is null
			delete responseHeader;
			throw std::runtime_error("Error: sendKeyResponse is null.");
		}
	}
	catch (const std::exception &e)
	{
		// Handle any exceptions
		std::cerr << "Exception occurred: " << e.what() << std::endl;

		// Cleanup allocated memory
		delete responseHeader;

		return false;
	}
}

bool ResponseHandler::compareCRC(boost::asio::ip::tcp::socket &s, std::string filePath)
{
	ResponseHeader *responseheader = new ResponseHeader;
	FileTransferHandler::readFromServer(responseheader, RESPONSE_HEADER_SIZE, s);
	if (responseheader->code == ServerFailed)
	{
		std::cerr << "server responded with an error" << std::endl;
		delete responseheader;
		return false;
	}
	if (responseheader->code != FileRecValidCRC)
	{
		return false;
	}
	std::string cksumClient = readfile(filePath);
	FileValidCRCResponse *response = new FileValidCRCResponse;
	FileTransferHandler::readFromServer(response, responseheader->payload_size, s);
	std::string cksumServer = std::to_string(response->crc);
	if (cksumClient == cksumServer)
	{
		delete responseheader;
		delete response;
		return true;
	}
	delete responseheader;
	delete response;
	return false;
}

void ResponseHandler::confirmMessage(boost::asio::ip::tcp::socket &s)
{
	ResponseHeader *responseHeader = new ResponseHeader;
	FileTransferHandler::readFromServer(responseHeader, RESPONSE_HEADER_SIZE, s);
	if (responseHeader->code != ConfirmMessage)
	{
		throw std::exception("Failed to confirm message");
	}
	DeniedReconnectResponse *response = new DeniedReconnectResponse;
	FileTransferHandler::readFromServer(response, responseHeader->payload_size, s);
	delete responseHeader;
}

void ResponseHandler::serverFailedResponse()
{
	throw std::exception("Server failed to respond");
}