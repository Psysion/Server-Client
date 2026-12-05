#include "Utils.h"

//ctor
Utils::Utils() {
    
}
//dtor
Utils::~Utils() {
}
std::string Utils::hextoascii(unsigned char* uuid, size_t length) {
    std::stringstream con;
    con << std::hex << std::setfill('0');

    for (size_t i = 0; i < length; i++)
        con << std::setw(2) << (static_cast<unsigned>(uuid[i]) & 0xFF);
    return con.str();
	
}

void Utils::asciitohex(unsigned char* uuid, const std::string& line, size_t length) {
    std::string bytes;
    std::stringstream con;
    con << std::hex << std::setfill('0');

    for (size_t i = 0; i < length * 2; i += 2)
    {
        con << std::hex << line.substr(i, 2);
        int byte;
        con >> byte;
        bytes += (byte & 0xFF);
        con.str(std::string());
        con.clear();
    }
    memcpy(uuid, bytes.c_str(), length);


}

bool Utils::doesMeInfoExist() {
    std::ifstream file;

    // simply try to open the file and return the result
    file.open(ME_INFO_FILE);
    if (file) {
        file.close(); // still need to close it
        return true;
    }
    else {
        return false;
    }
}


void Utils::generateKeys() {
    RSAPrivateWrapper wrapper;
    this->public_key = wrapper.getPublicKey();
    this->private_key = Base64Wrapper::encode(wrapper.getPrivateKey());

}
std::string Utils::getEncryptedContent(std::string fileContent) {
    std::string encrypted_content = aes_key.encrypt(fileContent.c_str(), fileContent.length());
    return encrypted_content;
}

void Utils::setAESKey(const std::string& _aes_key) {
    std::string private_key_encoded = this->private_key;
    std::string private_key_decoded = Base64Wrapper::decode(private_key_encoded);
    RSAPrivateWrapper rsapriv(private_key_decoded);
    std::string decrypted_aes_key = rsapriv.decrypt(_aes_key);
    aes_key = AESWrapper(decrypted_aes_key);

}

void Utils::setPrivateKey(const std::string& privateKey) {
    this->private_key = privateKey;
}

std::string Utils::getPublicKey() {
	return this->public_key;
}

std::string Utils::getPrivateKey() {
	return this->private_key;
}