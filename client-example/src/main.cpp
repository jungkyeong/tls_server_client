#include "main.h"
#include "Util.h"
#include "Define.h"
#include "ConfigRead.h"
#include "../lib/json/json.h"
#include <arpa/inet.h>
#include <openssl/ssl.h> // SSL 
#include <openssl/evp.h>
#include <openssl/err.h>
#include <unistd.h>
#include <signal.h> // program stop cmd
#include <string>
#include <cstring>
#include <dlfcn.h> // library load

Util util;
ConfigRead configread;

int main() {

    int port =0;
    

    // config read
    std::vector<ConfigList> configs = configread.config_get_all(CONFIG_ROOT);
    for (const auto& entry : configs) { // print
        std::cout << entry.key << " = " << entry.value << std::endl;
        if(entry.key == "port"){
            printf("realm name: %s \n", entry.value.c_str());
        }
    }

    // Init Server TLS


    for (auto& entry : configs) { // clear
        std::fill(entry.value.begin(), entry.value.end(), '\0');
    }
    return 0;
}