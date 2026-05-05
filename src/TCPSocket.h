#pragma once

#include "Socket.h"
#include <openssl/ssl.h>

namespace network {

class TCPSocket : public Socket {
public:
    
    explicit TCPSocket(const std::string& host, int port, bool use_tls = true,
                        const std::string& tls_ca_path = "/etc/ssl/certs/ca-certificates.crt");
    virtual ~TCPSocket();

    TCPSocket(const TCPSocket&) = delete;
    TCPSocket& operator=(const TCPSocket&) = delete;
    TCPSocket(TCPSocket&& other) noexcept;
    TCPSocket& operator=(TCPSocket&& other) noexcept;

    int connect_async();
    int tls_handshake();
    void enable_ktls();

    SSL* tls() const { return tls_; }
    bool use_tls() const { return use_tls_; }
    bool ktls_tx_enabled() const { return ktls_tx_; }
    bool ktls_rx_enabled() const { return ktls_rx_; }

protected:
    bool use_tls_;
    SSL_CTX* tls_ctx_ = nullptr;
    SSL* tls_ = nullptr;
    bool ktls_tx_ = false;
    bool ktls_rx_ = false;
};

} // end of namespace network