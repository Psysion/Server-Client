#include "RequestHandler.h"


//ctor
RequestHandler::RequestHandler() {
}
//dtor
RequestHandler::~RequestHandler() {
}

void RequestHandler::requestRegistration(RequestHeader* header, std::string name, boost::asio::ip::tcp::socket& s) {
	RegisterRequest* request = new RegisterRequest;
	strncpy_s(request->name, MAX_NAME, name.c_str(), MAX_NAME - 1);
	request->name[MAX_NAME - 1] = '\0';//ensure null termination
	FileTransferHandler::writeToServer(header, REQUEST_HEADER_SIZE, s);
	FileTransferHandler::writeToServer(request, MAX_NAME, s);
	delete request;
	
}

void RequestHandler::sendPublicKey(RequestHeader* header, std::string name, std::string public_key, boost::asio::ip::tcp::socket& s) {

	SendKeyRequest* send_key = new SendKeyRequest;
	strncpy_s(send_key->name, MAX_NAME, name.c_str(), MAX_NAME - 1);
	memcpy(send_key->public_key, public_key.c_str(), PUBLIC_KEY_SIZE);
	FileTransferHandler::writeToServer(header, REQUEST_HEADER_SIZE, s);//send header
	FileTransferHandler::writeToServer(send_key, MAX_NAME + PUBLIC_KEY_SIZE, s);//send request
	delete send_key;

}

void RequestHandler::reconnectRequest(RequestHeader* header, boost::asio::ip::tcp::socket& s, std::string name) {
	ReconnectRequest* request = new ReconnectRequest;
	strncpy_s(request->name, MAX_NAME, name.c_str(), MAX_NAME - 1);
	request->name[MAX_NAME - 1] = '\0';//ensure null termination
	FileTransferHandler::writeToServer(header, REQUEST_HEADER_SIZE, s);
	FileTransferHandler::writeToServer(request, MAX_NAME, s);
	delete request;
}

void RequestHandler::sendFile(RequestHeader* header, std::string& filePath, boost::asio::ip::tcp::socket& s, Utils& utils) {
	// Open the file
	//Utils utils;
	std::ifstream file(filePath, std::ios::binary);
	if (!file.is_open()) {
		throw std::runtime_error("Failed to open file: " + filePath);
	}
	std::string fileName = TransferFileHandler::getFileName(filePath);
	std::uint32_t origFileSize = std::filesystem::file_size(filePath);
	// Read the entire file content
	std::string content = TransferFileHandler::getFileContent(filePath);
	// Encrypt the content
	std::string encryptedContent = utils.getEncryptedContent(content);
	uint32_t encryptedContentSize = std::ceil(static_cast<uint32_t>(encryptedContent.size()));

	// Calculate total number of chunks
	uint32_t totalChunks = ((encryptedContent.size()) / CHUNK_SIZE) + 1;

	for (size_t i = 0; i < totalChunks; ++i) {
		// Calculate chunk boundaries
		size_t start = i * CHUNK_SIZE;
		size_t end = std::min(start + CHUNK_SIZE, encryptedContent.size());
		size_t chunkSize = end - start;//16
		// Extract chunk of encrypted content
		std::string chunk = encryptedContent.substr(start, chunkSize);
		// Prepare the SendFileRequest
		SendFileRequest request;
		request.content_size = static_cast<unsigned int>(chunkSize);//4
		request.orig_size = static_cast<unsigned int>(origFileSize);//4
		request.packet_number = static_cast<unsigned int>(i + 1);//4
		request.total_packets = static_cast<unsigned int>(totalChunks);
		strcpy_s(request.filename, sizeof(request.filename), fileName.c_str());//255
		request.filename[MAX_FILENAME - 1] = '\0'; // Ensure null-termination
		memcpy(request.content, chunk.data(), chunkSize);//16
		request.content[chunkSize] = '\0'; // Null-terminate the content buffer//
		header->payload_size = MAX_FILENAME +  sizeof(request.content_size) + sizeof(request.orig_size) + sizeof(request.packet_number) + sizeof(request.total_packets) + chunkSize;
		FileTransferHandler::writeToServer(header, REQUEST_HEADER_SIZE, s);
		FileTransferHandler::writeToServer(&request, header->payload_size, s);
		std::cout << "File Sent!" << std::endl;
	}
	file.close();
}

void RequestHandler::validCRC(RequestHeader* header, boost::asio::ip::tcp::socket& s, std::string filePath) {
	std::string fileName = TransferFileHandler::getFileName(filePath);
	ValidCRCRequest* request = new ValidCRCRequest;
	strncpy_s(request->file_name, MAX_FILENAME, fileName.c_str(), MAX_FILENAME - 1);
	request->file_name[MAX_FILENAME - 1] = '\0';//ensure null termination
	FileTransferHandler::writeToServer(header, REQUEST_HEADER_SIZE, s);
	FileTransferHandler::writeToServer(request, MAX_FILENAME, s);
	delete request;
}

void RequestHandler::invalidCRC(RequestHeader* header, boost::asio::ip::tcp::socket& s, std::string filePath) {
	std::string fileName = TransferFileHandler::getFileName(filePath);
	InvalidCRCRequest* request = new InvalidCRCRequest;
	strncpy_s(request->file_name, MAX_FILENAME, fileName.c_str(), MAX_FILENAME - 1);
	request->file_name[MAX_FILENAME - 1] = '\0';//ensure null termination
	FileTransferHandler::writeToServer(header, REQUEST_HEADER_SIZE, s);
	FileTransferHandler::writeToServer(request, MAX_FILENAME, s);
	delete request;
}

void RequestHandler::invalid4CRC(RequestHeader* header, boost::asio::ip::tcp::socket& s, std::string filePath) {
	std::string fileName = TransferFileHandler::getFileName(filePath);
	Invalid4CRCRequest* request = new Invalid4CRCRequest;
	strncpy_s(request->file_name, MAX_FILENAME, fileName.c_str(), MAX_FILENAME - 1);
	request->file_name[MAX_FILENAME - 1] = '\0';//ensure null termination
	FileTransferHandler::writeToServer(header, REQUEST_HEADER_SIZE, s);
	FileTransferHandler::writeToServer(request, MAX_FILENAME, s);
	delete request;
}