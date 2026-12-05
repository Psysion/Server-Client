#pragma once
#include <boost/asio.hpp>
#include <fstream>
#include <sstream>
#include <filesystem>
#include <iostream>
#include <string>
#include "Globals.h"
#include "Base64Wrapper.h"
#include "Utils.h"

class MeInfoHandler
{
private:
	std::string client_name;
	unsigned char* uuid = new unsigned char[CLIENT_UUID_SIZE]{0};
	//std::string uuid;
	std::string priv_key;

public:
	MeInfoHandler();
	~MeInfoHandler();
	/*
	* Load the MeInfo file and set the client_name, uuid, and priv_key
	* 	
	*/
	void loadMeFile();
	/*
	* Create the MeInfo file with the client name, uuid, and private key
	*/
	void createMeInfoFile(std::string name, unsigned char uuid[], std::string priv_key);
	/*
	* Remove the MeInfo file
	* 	
	*/
	static void removeMeInfoFile();
	/*
	* Get the private key from the me info file
	*/
	std::string getPrivKey();
	/*
	* Get the uuid from the me info file
	*/
	unsigned char* getUuid();
	/*
	* Get the client name from the me info file
	*/
	std::string getClientName();
};