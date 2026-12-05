#pragma once
#include <filesystem>
#include <iostream>
#include <string>
#include <boost/asio.hpp>
#include <boost/crc.hpp>
#include "Globals.h"
#include "ResponseHandler.h"
#include "MeInfoHandler.h"
#include "PrivFileHandler.h"
#include "TransferFileHandler.h"
#include "cksum_new.h"
#include "RSAWrapper.h"
#include "AESWrapper.h"
#include "FileTransferHandler.h"
#include "Utils.h"



class ResponseHandler {
private:
	Utils utils;

public:
	ResponseHandler();
	~ResponseHandler();
	static unsigned char* successRegister(boost::asio::ip::tcp::socket& s);
	static bool sentKeySuccess(boost::asio::ip::tcp::socket& s, Utils& utils);
	static bool reconnectSuccess(boost::asio::ip::tcp::socket& s, Utils& utils);
	static bool compareCRC(boost::asio::ip::tcp::socket& s, std::string filePath);
	static void confirmMessage(boost::asio::ip::tcp::socket& s);
	static void serverFailedResponse();
	
}; 