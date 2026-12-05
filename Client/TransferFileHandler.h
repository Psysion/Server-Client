#pragma once
#include "Globals.h"
#include "AESWrapper.h"
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <filesystem>
#include <boost/asio.hpp>

using std::string;

class TransferFileHandler
{

	private:
		std::string ip;
		std::string port;
		std::string client_name;
		std::string filePath;
	public:
	TransferFileHandler();
	~TransferFileHandler();
	std::string getIp();
	std::string getPort();
	std::string getClientName();
	std::string getFilePath();
	static std::string getFileContent(std::string filePath);
	static std::string getFileName(const std::string& filePath);

};
