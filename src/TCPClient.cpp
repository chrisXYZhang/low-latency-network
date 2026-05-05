#include "TCPClient.h"

#include <openssl/err.h>
#include <sys/uio.h>
#include <unistd.h>
#include <vector>

namespace network {

TCPClient::TCPClient(const std::string& host, int port, bool use_tls, const std::string& tls_ca_path)
                    : TCPSocket(host, port, use_tls, tls_ca_path) 
{

}

ssize_t 
TCPClient::send(const void* data, size_t len, int flags) 
{
    if (use_tls_ && ktls_tx_enabled()) {
        return ::send(fd_, data, len, flags | MSG_DONTWAIT);
    }
    else if (use_tls_) {
        return SSL_write(tls_, data, len);
    }
    else {
        return ::send(fd_, data, len, flags | MSG_DONTWAIT);
    }
}

ssize_t 
TCPClient::recv(void* buf, size_t len, int flags) 
{
    if (use_tls_ && ktls_rx_enabled()) {
        return ::recv(fd_, buf, len, flags | MSG_DONTWAIT);
    }
    else if (use_tls_) {
        return SSL_read(tls_, buf, len);
    }
    else {
        return ::recv(fd_, buf, len, flags | MSG_DONTWAIT);
    }
}

ssize_t 
TCPClient::send_all(const void* data, size_t len, int flags) 
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t ret =
            send(static_cast<const char*>(data) + sent, len - sent, flags);
        if (ret <= 0) {
            if (ret == 0 ||
                (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                return -1;
            }
            if (use_tls_ && !ktls_tx_enabled()) {
                int err = SSL_get_error(tls_, ret);
                if (err != SSL_ERROR_WANT_WRITE)
                    return -1;
            }
            continue;
        }
        sent += ret;
    }
    return sent;
}

ssize_t
TCPClient::recv_all(void* buf, size_t len, int flags) 
{ // unlikely path for client recv, skip optimize
    size_t received = 0;
    while (received < len) {
        ssize_t ret =
            recv(static_cast<char*>(buf) + received, len - received, flags);
        if (ret <= 0) {
            if (ret == 0 ||
                (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                return -1;
            }
            if (use_tls_ && !ktls_rx_enabled()) {
                int err = SSL_get_error(tls_, ret);
                if (err != SSL_ERROR_WANT_READ)
                    return -1;
            }
            continue;
        }
        received += ret;
    }
    return received;
}

ssize_t 
TCPClient::send(const struct iovec* iov, int iovcnt, int flags) 
{
    if (use_tls_ && ktls_tx_enabled()) {
        struct msghdr msg = {};
        msg.msg_iov = const_cast<struct iovec*>(iov);
        msg.msg_iovlen = iovcnt;
        return sendmsg(fd_, &msg, flags | MSG_DONTWAIT);
    }
    else if (use_tls_) {
        // TODO low latency optimization
        size_t total_len = 0;
        for (int i = 0; i < iovcnt; ++i)
            total_len += iov[i].iov_len;
        std::vector<char> temp(total_len);
        size_t offset = 0;
        for (int i = 0; i < iovcnt; ++i) {
            std::memcpy(temp.data() + offset, iov[i].iov_base, iov[i].iov_len);
            offset += iov[i].iov_len;
        }
        return SSL_write(tls_, temp.data(), total_len);
    }
    else {
        struct msghdr msg = {};
        msg.msg_iov = const_cast<struct iovec*>(iov);
        msg.msg_iovlen = iovcnt;
        return sendmsg(fd_, &msg, flags | MSG_DONTWAIT);
    }
}

ssize_t
TCPClient::recv(struct iovec* iov, int iovcnt, int flags) 
{ // unlikely path for client recv, skip optimize
    if (use_tls_ && ktls_rx_enabled()) {
        struct msghdr msg = {};
        msg.msg_iov = iov;
        msg.msg_iovlen = iovcnt;
        return recvmsg(fd_, &msg, flags | MSG_DONTWAIT);
    }
    else if (use_tls_) {
        size_t total_len = 0;
        for (int i = 0; i < iovcnt; ++i)
            total_len += iov[i].iov_len;
        std::vector<char> temp(total_len);
        ssize_t ret = SSL_read(tls_, temp.data(), total_len);
        if (ret <= 0)
            return ret;

        size_t copied = 0;
        for (int i = 0; i < iovcnt && copied < static_cast<size_t>(ret); ++i) {
            size_t to_copy =
                std::min(iov[i].iov_len, static_cast<size_t>(ret - copied));
            std::memcpy(iov[i].iov_base, temp.data() + copied, to_copy);
            copied += to_copy;
        }
        return ret;
    }
    else {
        struct msghdr msg = {};
        msg.msg_iov = iov;
        msg.msg_iovlen = iovcnt;
        return recvmsg(fd_, &msg, flags | MSG_DONTWAIT);
    }
}

ssize_t 
TCPClient::send_all(const struct iovec* iov, int iovcnt, int flags) 
{
    std::vector<struct iovec> iov_copy(iov, iov + iovcnt);

    size_t total_sent = 0;
    int remaining = iovcnt;
    struct iovec* current = iov_copy.data();

    while (remaining > 0) {
        ssize_t ret = send(current, remaining, flags);
        if (ret <= 0) {
            if (ret == 0 ||
                (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
                return -1;
            if (use_tls_ && !ktls_tx_enabled()) {
                int err = SSL_get_error(tls_, ret);
                if (err != SSL_ERROR_WANT_WRITE)
                    return -1;
            }
            continue;
        }

        total_sent += ret;
        ssize_t consumed = ret;
        while (remaining > 0 && consumed >= current->iov_len) {
            consumed -= current->iov_len;
            ++current;
            --remaining;
        }
        if (remaining > 0 && consumed > 0) {
            current->iov_base = static_cast<char*>(current->iov_base) + consumed;
            current->iov_len -= consumed;
        }
    }

    return static_cast<ssize_t>(total_sent);
}

ssize_t 
TCPClient::recv_all(struct iovec* iov, int iovcnt, int flags) 
{
    // unlikely path for client recv, skip optimize
    std::vector<struct iovec> iov_copy(iov, iov + iovcnt);
    ssize_t total_received = 0;
    int remaining = iovcnt;
    struct iovec* current = iov_copy.data();

    while (remaining > 0) {
        ssize_t ret = recv(current, remaining, flags);
        if (ret <= 0) {
            if (ret == 0 ||
                (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
                return -1;
            if (use_tls_ && !ktls_rx_enabled()) {
                int err = SSL_get_error(tls_, ret);
                if (err != SSL_ERROR_WANT_READ)
                    return -1;
            }
            continue;
        }

        total_received += ret;
        ssize_t consumed = ret;
        while (remaining > 0 && consumed >= current->iov_len) {
            consumed -= current->iov_len;
            ++current;
            --remaining;
        }
        if (remaining > 0 && consumed > 0) {
            current->iov_base = static_cast<char*>(current->iov_base) + consumed;
            current->iov_len -= consumed;
        }
    }

    return total_received;
}

} // end of namespace network