#pragma once

#include <iostream>
#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include "Util.h"

// test file data
const char* file_data = "asd";

//========== json message ==========//
std::string resp_msg;

//========== TLS ==========//
SSL_CTX* ssl_ctx = nullptr;
int server_h = -1; // TLS server handler

//========== file root ==========//
#define JSON_LIB "./lib/json/libjsoncpp.so"
#define CONFIG_ROOT "./cfg/config.txt"
#define SEC_CONFIG_ROOT "./cfg/secret_config.txt"