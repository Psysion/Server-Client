#include "MeInfoHandler.h"

MeInfoHandler::MeInfoHandler()
{
}
MeInfoHandler::~MeInfoHandler()
{
}
void MeInfoHandler::loadMeFile() {
	std::ifstream file;
	file.open(ME_INFO_FILE);
	if (!file) {
		std::cerr << "Error: Could not open file " << ME_INFO_FILE << std::endl;
		exit(1);
	}
	std::string line;
	//get client name
	std::getline(file, client_name);
	if(client_name.empty()) {
		std::cerr << "Error: Client name is empty" << std::endl;
		return;
	}
	//get uuid
	std::getline(file, line);
	if(line.empty()) {
		std::cerr << "Error: UUID is empty" << std::endl;
		return;
	}
	//transform from uuid(hex) to string
	Utils::asciitohex(uuid, line, CLIENT_UUID_SIZE);
	while (std::getline(file, line)) {
		priv_key += line;
	}
	file.close();

}

void MeInfoHandler::createMeInfoFile(std::string name, unsigned char uuid[], std::string priv_key) {
	std::ofstream file;
	file.open(ME_INFO_FILE);
	if (!file) {
		std::cerr << "Error: Could not open file " << ME_INFO_FILE << std::endl;
		exit(1);
	}
	//write client name
	file << name << std::endl;
	//write uuid
	file << Utils::hextoascii(uuid, CLIENT_UUID_SIZE) << std::endl;
	//write private key
	file << priv_key << std::endl;
	file.close();
} 



void MeInfoHandler::removeMeInfoFile() {
	std::filesystem::remove(ME_INFO_FILE);
}

std::string MeInfoHandler::getClientName() {
	return this->client_name;
}

unsigned char* MeInfoHandler::getUuid() {
	return this->uuid;
}

std::string MeInfoHandler::getPrivKey() {
	return this->priv_key;
}

