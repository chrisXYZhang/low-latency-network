#include "TCPSocket.h"

#include <iostream>
#include <linux/tls.h>
#include <openssl/err.h>
#include <openssl/opensslv.h>
#include <openssl/ssl.h>

//#pragma message("OpenSSL header version: " OPENSSL_VERSION_TEXT)

#include <stdexcept>


namespace network {

TCPSocket::TCPSocket(const std::string& host, int port, bool use_tls, const std::string& tls_ca_path)
                    : Socket(host, port, SOCK_STREAM), use_tls_(use_tls) 
{
    if (use_tls_) {
        tls_ctx_ = SSL_CTX_new(TLS_client_method());
        if (!tls_ctx_) {
            ERR_print_errors_fp(stderr);
            throw std::runtime_error("SSL_CTX_new failed");
        }

        SSL_CTX_set_verify(tls_ctx_, SSL_VERIFY_PEER, nullptr);
        // Load CA certificates for proper verification
        if (SSL_CTX_load_verify_locations(tls_ctx_, tls_ca_path.c_str(), nullptr) !=
            1) {
            ERR_print_errors_fp(stderr);
            throw std::runtime_error("SSL_CTX_load_verify_locations failed");
        }

        tls_ = SSL_new(tls_ctx_);
        if (!tls_) {
            ERR_print_errors_fp(stderr);
            SSL_CTX_free(tls_ctx_);
            tls_ctx_ = nullptr;
            throw std::runtime_error("SSL_new failed");
        }

        SSL_set_fd(tls_, fd_);

        if (SSL_set_tlsext_host_name(tls_, host.c_str()) != 1) {
            ERR_print_errors_fp(stderr);
            SSL_free(tls_);
            tls_ = nullptr;
            SSL_CTX_free(tls_ctx_);
            tls_ctx_ = nullptr;
            throw std::runtime_error("SSL_set_tlsext_host_name failed");
        }
    }
}

TCPSocket::~TCPSocket() 
{
    if (tls_) {
        SSL_shutdown(tls_);
        SSL_free(tls_);
        tls_ = nullptr;
    }
    if (tls_ctx_) {
        SSL_CTX_free(tls_ctx_);
        tls_ctx_ = nullptr;
    }
}

TCPSocket::TCPSocket(TCPSocket&& other) noexcept
    : Socket(std::move(other)), use_tls_(other.use_tls_),
    tls_ctx_(other.tls_ctx_), tls_(other.tls_), ktls_tx_(other.ktls_tx_),
    ktls_rx_(other.ktls_rx_) 
{
    other.tls_ctx_ = nullptr;
    other.tls_ = nullptr;
    other.ktls_tx_ = false;
    other.ktls_rx_ = false;
}

TCPSocket& TCPSocket::operator=(TCPSocket&& other) noexcept 
{
    if (this != &other) {
        Socket::operator=(std::move(other));
        if (tls_) {
            SSL_shutdown(tls_);
            SSL_free(tls_);
            tls_ = nullptr;
        }
        if (tls_ctx_) {
            SSL_CTX_free(static_cast<SSL_CTX*>(tls_ctx_));
            tls_ctx_ = nullptr;
        }
        use_tls_ = other.use_tls_;
        tls_ctx_ = other.tls_ctx_;
        tls_ = other.tls_;
        ktls_tx_ = other.ktls_tx_;
        ktls_rx_ = other.ktls_rx_;
        other.tls_ctx_ = nullptr;
        other.tls_ = nullptr;
        other.ktls_tx_ = false;
        other.ktls_rx_ = false;
    }
    return *this;
}

/// <summary>
/// Initiates a non-blocking TCP connection.
/// Attempts to connect the socket to the remote address asynchronously.
/// - Returns 1 if the connection is immediately established
/// - Returns 0 if the connection is in progress (EINPORGRESS)
/// - Returns -1 if an error occurs (other errno)
/// With event loops: if the connection is in progress, 
/// the caller should wait for the coekt to become writable to complete the connection.
/// Hanldes EINTR by retrying.
/// </summary>
/// <returns></returns>
int 
TCPSocket::connect_async() 
{
    int ret;
    do {
        // ret: 0 = connected, -1 + EINPROGRESS = connecting, -1 + else = retry
        ret = connect(fd_, reinterpret_cast<const sockaddr*>(&addr_), addr_len_);
        if (ret == -1 && errno != EINPROGRESS && errno != EINTR) {
            perror("connect");
            return -1;
        }
    } while (ret == -1 && errno == EINTR);
    return ret == 0 ? 1 : 0;
}

int 
TCPSocket::tls_handshake() 
{
    if (!use_tls_)
        return 1;
    SSL_set_options(tls_, SSL_OP_ENABLE_KTLS);
    int ret = SSL_connect(tls_);
    if (ret <= 0) {
        int err = SSL_get_error(tls_, ret);
        ERR_print_errors_fp(stderr); // TODO pass in log stream
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
            return 0;
        return -1;
    }
    enable_ktls();
    return 1;
}

void 
TCPSocket::enable_ktls() 
{
    if (!use_tls_)
        return;

    int one = 1;
    setsockopt(fd_, SOL_TLS, TLS_RX, &one, sizeof(one));
    setsockopt(fd_, SOL_TLS, TLS_TX, &one, sizeof(one));

    int tx_val = 0;
    socklen_t tx_len = sizeof(tx_val);
    if (getsockopt(fd_, SOL_TLS, TLS_TX, &tx_val, &tx_len) == 0 && tx_val == 1)
        ktls_tx_ = true;
    else
        ktls_tx_ = false;

    int rx_val = 0;
    socklen_t rx_len = sizeof(rx_val);
    if (getsockopt(fd_, SOL_TLS, TLS_RX, &rx_val, &rx_len) == 0 && rx_val == 1)
        ktls_rx_ = true;
    else
        ktls_rx_ = false;

    if (!ktls_tx_)
        perror("kTLS TX failed");
    if (!ktls_rx_)
        perror("kTLS RX failed");

        /*
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    ktls_tx_ = SSL_get_ktls_send(tls_);
    ktls_rx_ = SSL_get_ktls_recv(tls_);
#else
    ktls_tx_ = false;
    ktls_rx_ = false;
#endif
*/
    if (!ktls_tx_)
        std::cerr << "kTLS TX not enabled (cipher may not be supported or kernel support missing)\n";
    if (!ktls_rx_)
        std::cerr << "kTLS RX not enabled (cipher may not be supported or kernel support missing)\n";
}

} // end of namespace network