#pragma once

#include "EventLoop.h"
#include "TCPClient.h"
#include "IOuringPolicy.h"

#include <array>
#include <chrono>
#include <functional>
#include <string>
#include <vector>
#include <memory>

namespace network {

// limits, for DOS protection
constexpr size_t kRecvBufferSize = 65536;
constexpr size_t kMaxPayloadSize = kRecvBufferSize;
constexpr size_t kMaxBufferSize = kRecvBufferSize * 3;
constexpr size_t kMaxMessageSize = kRecvBufferSize * 3;

enum class State {
    Disconnected,
    Connecting,
    TLSHandshake,
    WSHandshake,
    Open,
    Closing,
    Closed,
    Error
};

class RingBuffer {
public:
    static constexpr size_t BUFFER_SIZE = 1 << 20;

    RingBuffer() 
        : buffer_(new char[BUFFER_SIZE])
        , head_(0)
        , tail_(0)
        , used_(0)
        , owns_buffer_(true)
    {

    }

    RingBuffer(void* buffer, size_t buffer_size)
        : buffer_(static_cast<char*>(buffer))
        , head_(0)
        , tail_(0)
        , used_(0)
        , owns_buffer_(false)
    {

    }

    ~RingBuffer()
    {
        if (owns_buffer_) 
            delete[] buffer_;
    }

    void reset_with_external_buffer(void* buffer, size_t size) {
        if (owns_buffer_) {
            delete[] buffer_;
        }
        buffer_ = static_cast<char*>(buffer);
        head_ = 0;
        tail_ = 0;
        used_ = 0;
        owns_buffer_ = false;
    }

    void defragment_if_needed(size_t threshold) 
    {
        if (used_ == 0) {
            head_ = tail_ = 0;
            return;
        }

        size_t contiguous_avail;
        if (tail_ >= head_) {
            contiguous_avail = BUFFER_SIZE - tail_;
        }
        else {
            contiguous_avail = head_ - tail_;
        }

        if (contiguous_avail >= threshold)
            return;

        std::memmove(buffer_, &buffer_[head_], used_);
        head_ = 0;
        tail_ = used_;
    }

    void force_defrag() { defragment_if_needed(BUFFER_SIZE + 1); }

    char* get_contiguous_write_ptr(size_t& avail) 
    {
        if (tail_ >= head_) {
            avail = std::min(BUFFER_SIZE - tail_, BUFFER_SIZE - used_);
        }
        else {
            avail = head_ - tail_;
        }
        return &buffer_[tail_];
    }

    void advance_tail(ssize_t bytes) 
    {
        if (bytes <= 0)
            return;
        tail_ = (tail_ + bytes) & (BUFFER_SIZE - 1);
        used_ += bytes;
    }

    void get_read_spans(const char*& span1, size_t& len1, const char*& span2, size_t& len2) const 
    {
        span1 = &buffer_[head_];
        if ((head_ + used_) <= BUFFER_SIZE) {
            len1 = used_;
            span2 = nullptr;
            len2 = 0;
        }
        else {
            len1 = BUFFER_SIZE - head_;
            span2 = &buffer_[0];
            len2 = used_ - len1;
        }
    }

    void consume(size_t bytes) 
    {
        if (bytes > used_)
            bytes = used_;
        head_ = (head_ + bytes) & (BUFFER_SIZE - 1);
        used_ -= bytes;
    }

    size_t size() const { return used_; }
    size_t capacity() const { return BUFFER_SIZE; }
    bool empty() const { return used_ == 0; }
    bool full() const { return used_ == BUFFER_SIZE; }

private:
    char*  buffer_;
    size_t head_ = 0;
    size_t tail_ = 0;
    size_t used_ = 0;
    bool owns_buffer_ = false;
};


class IOuringPolicy;
class EpollPolicy;
// Differentiate IO_uring from other IO policies
template <typename T>
struct is_iouring_loop : std::false_type {};

template <>
struct is_iouring_loop<network::EventLoop<network::IOuringPolicy>> : std::true_type {};



template <typename EventLoop> 
class TCPConnection
{
public:
    TCPConnection(const std::string& host, int port, bool use_tls,
                    const std::string& ws_path, EventLoop& loop,
                    const std::string& tls_ca_path = "/etc/ssl/certs/ca-certificates.crt");
    ~TCPConnection();

    TCPConnection(const TCPConnection&) = delete;
    TCPConnection& operator=(const TCPConnection&) = delete;
    TCPConnection(TCPConnection&&) = delete;
    TCPConnection& operator=(TCPConnection&&) = delete;

    using ConnectCallback = std::function<void(bool success)>;
    using MessageCallback = std::function<void(const char* data, size_t len, bool is_text)>;
    using ErrorCallback = std::function<void(int err)>;
    using CloseCallback = std::function<void()>;

    void start();
    void close(int err);
    State state() const { return state_; }

    void set_on_connect(ConnectCallback cb) { on_connect_ = std::move(cb); }
    void set_on_message(MessageCallback cb) { on_message_ = std::move(cb); }
    void set_on_error(ErrorCallback cb) { on_error_ = std::move(cb); }
    void set_on_close(CloseCallback cb) { on_close_ = std::move(cb); }

    void send_text(const std::string& msg);
    void send_binary(const void* data, size_t len);
    void check_idle();

private:
    TCPClient client_;
    EventLoop& loop_;
    State state_ = State::Disconnected;

    // init to noop
    ConnectCallback on_connect_ = [](bool) {};
    MessageCallback on_message_ = [](const char*, size_t, bool) {};
    ErrorCallback on_error_ = [](int) {};
    CloseCallback on_close_ = []() {};

    std::string ws_path_;
    std::string ws_key_;
    char message_buffer_[kMaxMessageSize]; // fixed-size array for fragmented
    // messages
    size_t message_size_ = 0;
    uint8_t message_opcode_ = 0;
    RingBuffer ring_buffer_;

    std::chrono::steady_clock::time_point last_activity_;

    static constexpr std::chrono::seconds kIdleThreshold{10};
    static constexpr std::chrono::seconds kTimeoutThreshold{30};

    bool close_sent_ = false;
    bool close_received_ = false;
    std::chrono::steady_clock::time_point closing_start_;
    static constexpr std::chrono::seconds kCloseTimeout{5};
    void finalize_close(bool is_error = false);

    void handle_event(int fd, uint32_t events);
    
    void handle_iouring_read(int fd); // for receiving from socket fd through io_uring

    void io_uring_read_callback(void *buffer, int size);

    void handle_regular_read(int fd); // for receiving from socket fd directly


    void handle_ws_handshake();
    void handle_tls_handshake();
    void parse_ws_handshake_response();
    void parse_ws_frame();
    void send_ws_frame(const void* data, size_t len, uint8_t opcode, bool fin = true, uint8_t rsv = 0);

    void send_frame_iouring(unsigned char* header, int header_len, char* payload, size_t payload_len);

    void send_frame_regular(unsigned char* header, int header_len, char* payload, size_t payload_len);


    void send_close();
    void send_ping(); // Send empty ping to probe

    static constexpr bool uses_iouring = is_iouring_loop<EventLoop>::value;

};

} // end of namespace network