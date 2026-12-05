#pragma once
#include <fstream>
#include <sstream>
#include <filesystem>
#include <iostream>
#include <string>
#include "Globals.h"
#include "Utils.h"
#include "Base64Wrapper.h"

class PrivFileHandler {
public:
	PrivFileHandler();
	~PrivFileHandler();
	void createPrivFile(std::string priv_key);
	static std::string getPrivFile();

};