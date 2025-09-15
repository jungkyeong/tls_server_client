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


/**
 * @brief Init TLS Server
 * @param cert_file_root TLS config cert file root
 * @param key_file_root TLS config private key file root
 * @param ca_file_root TLS config CA file root
 * @param port un
 * @return Success 0 Fail -1
*/
int init_tls_server(const char* cert_file_root, const char* key_file_root, const char* ca_file_root, int port){

    // SSL Server Init
    SSL_load_error_strings();
    OpenSSL_add_ssl_algorithms();
    SSL_library_init();

    // Init Context
    ssl_ctx = SSL_CTX_new(TLS_server_method());
    if(!ssl_ctx){
        DBG_PRINT("SSL_CTX_new failed \n");
        return -1;
    }

    // Setting TLS 1.3v
    SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ssl_ctx, TLS1_3_VERSION);

    // Cert load
    if (SSL_CTX_use_certificate_file(ssl_ctx, cert_file_root, SSL_FILETYPE_PEM) <= 0) {
        DBG_PRINT("Certificate load failed \n");
        ERR_print_errors_fp(stderr);
        return FAIL;
    }

    // Private key load
    if (SSL_CTX_use_PrivateKey_file(ssl_ctx, key_file_root, SSL_FILETYPE_PEM) <= 0) {
        DBG_PRINT("Private key load failed \n");
        ERR_print_errors_fp(stderr);
        return FAIL;
    }

    // Check Key pair valid
    if (!SSL_CTX_check_private_key(ssl_ctx)) {
        DBG_PRINT("Private key does not match certificate \n");
        return FAIL;
    }

    // CA file load, If used
    if (ca_file_root && strlen(ca_file_root) > 0) {
        if (!SSL_CTX_load_verify_locations(ssl_ctx, ca_file_root, nullptr)) {
            DBG_PRINT("CA file load failed \n");
            ERR_print_errors_fp(stderr);
            return FAIL;
        }
        SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER, nullptr);
    }

    // Create listen socket
    server_h = socket(AF_INET, SOCK_STREAM, 0);
    if (server_h == -1) {
        DBG_PRINT("Socket creation failed \n");
        return FAIL;
    }

    // define socket object
    sockaddr_in tls_socket = {};
    tls_socket.sin_family = AF_INET; // AF_INET: IPv4
    tls_socket.sin_port = htons(port);
    tls_socket.sin_addr.s_addr = INADDR_ANY;

    bind(server_h, (struct sockaddr*)&tls_socket, sizeof(tls_socket));
    listen(server_h, CLIENT_MAX_COUNT); // listen count: client listen wait CLIENT_MAX_COUNT

    printf("TLS 1.3 server initialized on port: %d \n", port);
    return SUCCESS;
}

/**
 * @brief Free TLS Server resources
*/
void free_tls_server() {

    // socket close
    close(server_h);

    // Free SSL context
    if (ssl_ctx) {
        SSL_CTX_free(ssl_ctx);
        ssl_ctx = nullptr;
    }

    // Cleanup OpenSSL
    EVP_cleanup();
    ERR_free_strings();
    printf("TLS server free! \n");
}

int main() {

    int port =0;
    std::string tls_cert_root, tls_key_root = "";

    // config read
    std::vector<ConfigList> configs = configread.config_get_all(CONFIG_ROOT);
    for (const auto& entry : configs) { // print
        std::cout << entry.key << " = " << entry.value << std::endl;
        if(entry.key == "cert_root"){
            tls_cert_root = entry.value;
        }
        else if(entry.key == "key_root"){
            tls_key_root = entry.value;
        }
        else if(entry.key == "port"){
            port = std::stoi(entry.value);
        }
    }

    // Init Server TLS
    if (init_tls_server(tls_cert_root.c_str(), tls_key_root.c_str(), nullptr, port) != 0) {
        std::cerr << "TLS server initialization failed" << std::endl;
        return -1;
    }

    for (auto& entry : configs) { // config clear
        std::fill(entry.value.begin(), entry.value.end(), '\0');
    }

    free_tls_server(); // free server
    return 0;
}