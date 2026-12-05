#pragma once
#include <string>
#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <boost/algorithm/hex.hpp>
#include "RSAWrapper.h"
#include "AESWrapper.h"
#include "Base64Wrapper.h"
#include "PrivFileHandler.h"


#include "Globals.h"
class Utils {
private:
	AESWrapper aes_key;
	std::string public_key;
	std::string private_key;
	
public:
	

	Utils();
	~Utils();
	static std::string hextoascii(unsigned char* uuid, size_t length);
	static void asciitohex(unsigned char* dest, const std::string& src, size_t length);
	static bool doesMeInfoExist();
	void generateKeys();
	void setPrivateKey(const std::string& privateKey);
	std::string getPublicKey();
	std::string getPrivateKey();
	std::string getEncryptedContent(std::string fileContent);
	void setAESKey(const std::string& _aes_key);

};

