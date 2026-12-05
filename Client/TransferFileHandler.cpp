#include "TransferFileHandler.h"

TransferFileHandler::TransferFileHandler() {
	std::ifstream file;
	file.open(TRANSFER_FILE);

	if (!file) {
		file.close();
		throw std::exception("Error opening transfer.info file");
	}
	//read ip and port
	std::string line;
	std::getline(file, line);
	size_t pos = line.find(":");
	if (pos == std::string::npos) {
		file.close();
		throw std::exception("Error: IP and Port not in the right format.");
	}
	ip = line.substr(0, pos);
	port = line.substr(pos + 1);
	//check if port number exists, if not then use default port
	if (port.size() == 0 || port.size()<4) {
		port = DEFAULT_PORT;
	}
	//check if ip address is valid
	boost::asio::ip::address ip_address = boost::asio::ip::make_address(ip);
	if (!ip_address.is_v4()) {
		file.close();
		throw std::exception("Error: IP address is not valid.");
	}
	ip;

	//read name
	std::getline(file, client_name);
	if(client_name.size()>MAX_NAME || client_name.empty()) {
		file.close();
		throw std::exception("Error: Name is not in the right size.");
	}
	if(file.eof()) {
		file.close();
		throw std::exception("Error: File path is empty.");
	}

	//read file path
	std::getline(file, filePath);
	file.close();
}

//getters
std::string TransferFileHandler::getIp() {
	return ip;
}

std::string TransferFileHandler::getPort() {
	return port;
}

std::string TransferFileHandler::getClientName() {
	return client_name;
}

std::string TransferFileHandler::getFilePath() {
	return filePath;
}




std::string TransferFileHandler::getFileContent(std::string filePath) {
	std::ifstream file(filePath, std::ios::binary);
	if (!file.is_open()) {
		throw std::runtime_error("Failed to open file: " + filePath);
	}
	std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
	file.close();
	return content;

}


std::string TransferFileHandler::getFileName(const std::string& filePath) {
	std::string fileName = std::filesystem::path(filePath).filename().string();
	if (fileName.length() > MAX_FILENAME) {
		throw std::exception("Error: File name is too long.");
	}
	return fileName;
}

TransferFileHandler::~TransferFileHandler() {
}