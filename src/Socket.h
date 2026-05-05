#pragma once

#include <cstring>
#include <netdb.h>
#include <netinet/tcp.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

namespace network {

class Socket {
public:

    explicit Socket(const std::string& host, int port, int type = SOCK_STREAM)
        : fd_(-1), host_(host), port_(port)
    {
        // Translate human readable address to the corresponding ip address
        //
        addrinfo hints{}, * result = nullptr;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = type;

        if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints,
            &result) != 0) {
            perror("getaddrinfo");
            return;
        }

        for (addrinfo* rp = result; rp; rp = rp->ai_next) {
            fd_ =
                socket(rp->ai_family, rp->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                    rp->ai_protocol);
            if (fd_ != -1) {
                addr_len_ = rp->ai_addrlen;
                std::memcpy(&addr_, rp->ai_addr, addr_len_);
                break;
            }
        }
        freeaddrinfo(result);

        if (fd_ == -1) {
            perror("socket");
            return;
        }

        // Set socket options for low latency
        //
        int one = 1;
        setsockopt(fd_, SOL_SOCKET, SO_TIMESTAMPNS, &one, sizeof(one));
        if (type == SOCK_STREAM) {
            setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            setsockopt(fd_, IPPROTO_TCP, TCP_QUICKACK, &one, sizeof(one));
        }
    }

    virtual ~Socket() { close(); }

    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;

    Socket(Socket&& other) noexcept
        : fd_(other.fd_), addr_(other.addr_), addr_len_(other.addr_len_),
        host_(std::move(other.host_)), port_(other.port_) 
    {
        other.fd_ = -1;
    }

    Socket& operator=(Socket&& other) noexcept 
    {
        if (this != &other) {
            close();
            fd_ = other.fd_;
            addr_ = other.addr_;
            addr_len_ = other.addr_len_;
            other.fd_ = -1;
        }
        return *this;
    }

    int fd() const { return fd_; }

    void set_fd(int fd) 
    {
        if (fd_ != -1) {
            close();
        }
        fd_ = fd;
    }

    const std::string& host() const { return host_; }

    int port() const { return port_; }

    const sockaddr_storage& get_sockaddr() const { return addr_; }

    socklen_t get_addrlen() const { return addr_len_; }

    void close() 
    {
        if (fd_ != -1) {
            while (::close(fd_) == -1 && errno == EINTR) {
            }
            fd_ = -1;
        }
    }

protected:
    int fd_;
    const std::string host_;
    const int port_;

    sockaddr_storage addr_ = {};
    socklen_t addr_len_ = 0;
};

} // end of namespace network
