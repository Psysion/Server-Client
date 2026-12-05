#pragma once
#include <filesystem>
#include <iostream>
#include <string>
#include <boost/asio.hpp>
#include <boost/crc.hpp>
#include "Globals.h"
#include "ResponseHandler.h"
#include "TransferFileHandler.h"
#include "MeInfoHandler.h"
#include "PrivFileHandler.h"
#include "RSAWrapper.h"
#include "AESWrapper.h"
#include "FileTransferHandler.h"

class RequestHandler {
private:

public:
	RequestHandler();
	~RequestHandler();

	static void requestRegistration(RequestHeader* header, std::string name, boost::asio::ip::tcp::socket& src);
	static void sendPublicKey(RequestHeader* header, std::string name, std::string public_key, boost::asio::ip::tcp::socket& s);
	static void reconnectRequest(RequestHeader* header, boost::asio::ip::tcp::socket& s, std::string name);
	static void sendFile(RequestHeader* header, std::string& filePath, boost::asio::ip::tcp::socket& s, Utils& utils);
	static void validCRC(RequestHeader* header, boost::asio::ip::tcp::socket& s, std::string filePath);
	static void invalidCRC(RequestHeader* header, boost::asio::ip::tcp::socket& s, std::string filePath);
	static void invalid4CRC(RequestHeader* header, boost::asio::ip::tcp::socket& s, std::string filePath);
};