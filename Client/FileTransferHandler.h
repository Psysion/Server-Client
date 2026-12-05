#pragma once
#include <string>
#include <iostream>
#include <boost/asio.hpp>
#include <boost/crc.hpp>


using boost::asio::ip::tcp;
static class FileTransferHandler {
public:
	template<typename T>
	static void writeToServer(T* data, size_t size, boost::asio::ip::tcp::socket& socket) {
		// Serialize the data
		const unsigned char* serializedData = reinterpret_cast<const unsigned char*>(data);
		size_t sent_bytes = boost::asio::write(socket, boost::asio::buffer(serializedData, size));
		if (sent_bytes < size) {
			throw std::runtime_error("Incomplete data sent to server.");
		}
	}
	template<typename T>
	static void readFromServer(T* data, std::size_t size, boost::asio::ip::tcp::socket& socket) {
		//Create a mutable buffer to hold the incoming data
		std::array<char, sizeof(T)> buffer;
		boost::system::error_code ec;
		size_t bytesRead = socket.read_some(boost::asio::buffer(buffer), ec);
		// Check if the read operation was successful
		if (!ec)
		{
			// Copy the received data from the buffer to the provided struct
			std::memcpy(data, buffer.data(), bytesRead);
		}
		else
		{
			// Handle the error
			std::cerr << "Error reading from server: " << ec.message() << std::endl;
		}

	}

	template <typename T>
	static void readDynamicFromServer(T* data, boost::asio::ip::tcp::socket& src, size_t read_count) {
		unsigned char* data_temp = (unsigned char*)data;
		boost::asio::read(src, boost::asio::buffer(data_temp, read_count));
	}
};