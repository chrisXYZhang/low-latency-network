#pragma once

#include "TCPSocket.h"
#include <sys/uio.h> // struct iovec

namespace network {

class TCPClient : public TCPSocket {
public:
    explicit TCPClient(
        const std::string& host, int port, bool use_tls = true,
        const std::string& tls_ca_path = "/etc/ssl/certs/ca-certificates.crt");
    ~TCPClient() override = default;

    TCPClient(const TCPClient&) = delete;
    TCPClient& operator=(const TCPClient&) = delete;
    TCPClient(TCPClient&& other) noexcept = default;
    TCPClient& operator=(TCPClient&& other) noexcept = default;

    // Raw buffer I/O
    ssize_t send(const void* data, size_t len, int flags = 0);
    ssize_t recv(void* buf, size_t len, int flags = 0);
    ssize_t send_all(const void* data, size_t len, int flags = 0);
    ssize_t recv_all(void* buf, size_t len, int flags = 0);

    // Scatter/gather I/O
    ssize_t send(const struct iovec* iov, int iovcnt, int flags = 0);
    ssize_t recv(struct iovec* iov, int iovcnt, int flags = 0);
    ssize_t send_all(const struct iovec* iov, int iovcnt, int flags = 0);
    ssize_t recv_all(struct iovec* iov, int iovcnt, int flags = 0);
};

} // end of namespace network