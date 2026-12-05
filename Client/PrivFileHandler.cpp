#include "PrivFileHandler.h"

PrivFileHandler::PrivFileHandler()
{
	//ctor
}
PrivFileHandler::~PrivFileHandler()
{
	//dtor
}

void PrivFileHandler::createPrivFile(std::string priv_key) {
	std::ofstream file;
	file.open(PRIVATE_KEY_FILE);
	if (!file) {
		std::cerr << "Error: Could not open file " << PRIVATE_KEY_FILE << std::endl;
		exit(1);
	}
	file << priv_key;
	file.close();

}

std::string PrivFileHandler::getPrivFile(){
	std::ifstream file;
	std::string priv_key;
	file.open(PRIVATE_KEY_FILE);
	if (!file) {
		std::cerr << "Error: Could not open file " << PRIVATE_KEY_FILE << std::endl;
		exit(1);
	}
	file >> priv_key;
	std::string private_key = Base64Wrapper::decode(priv_key);
	file.close();
	return private_key;
}