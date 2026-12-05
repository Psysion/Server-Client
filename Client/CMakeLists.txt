cmake_minimum_required(VERSION 3.20)
project(SecureFileClient CXX)

# The client is written for Windows and MSVC (it uses strncpy_s, memcpy_s,
# std::exception("message") and _rdrand32_step).
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Boost REQUIRED)
find_package(cryptopp CONFIG REQUIRED)

add_executable(client
    main.cpp
    AESWrapper.cpp
    Base64Wrapper.cpp
    RSAWrapper.cpp
    MeInfoHandler.cpp
    PrivFileHandler.cpp
    RequestHandler.cpp
    ResponseHandler.cpp
    TransferFileHandler.cpp
    Utils.cpp
    cksum_new.cpp
)

target_link_libraries(client PRIVATE Boost::headers cryptopp::cryptopp)

# The wrapper classes include Crypto++ headers without a folder prefix (for example
# <rsa.h>), but vcpkg installs them under include/cryptopp, so add that folder too.
get_target_property(CRYPTOPP_INCLUDE_DIRS cryptopp::cryptopp INTERFACE_INCLUDE_DIRECTORIES)
foreach(dir IN LISTS CRYPTOPP_INCLUDE_DIRS)
    target_include_directories(client PRIVATE "${dir}/cryptopp")
endforeach()

if(WIN32)
    target_compile_definitions(client PRIVATE _WIN32_WINNT=0x0A00)
    target_link_libraries(client PRIVATE ws2_32 mswsock)
endif()
