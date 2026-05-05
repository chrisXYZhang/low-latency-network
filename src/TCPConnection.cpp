#define LIKELY(x) __builtin_expect(!!(x), 1)
#define UNLIKELY(x) __builtin_expect(!!(x), 0)

#include "TCPConnection.h"
#include "EpollPolicy.h"
#include "IOuringPolicy.h"

#include <cstring>
#include <iostream>
#include <openssl/crypto.h> // memory comparison
#include <openssl/evp.h>    // base64 encoding
#include <openssl/rand.h>   // random WS key generation
#include <openssl/sha.h>    // handshake validation/SHA1
#include <random>
#include <simdutf.h> // fast SIMD UTF-8 validation
#include <sstream>


namespace network {

    using EventType = Event::PollEventType;

    constexpr uint32_t EventTypeCast(EventType type) {
        return static_cast<uint32_t>(type);
    }

    constexpr uint32_t kListenRead = EventTypeCast(EventType::Readable) |
        EventTypeCast(EventType::Error) |
        EventTypeCast(EventType::Hangup);

    constexpr uint32_t kListenWrite = EventTypeCast(EventType::Writable) |
        EventTypeCast(EventType::Error) |
        EventTypeCast(EventType::Hangup);

    constexpr uint32_t kListenReadWrite =
        EventTypeCast(EventType::Readable) | EventTypeCast(EventType::Writable) |
        EventTypeCast(EventType::Error) | EventTypeCast(EventType::Hangup);

    template <typename EventLoop>
    TCPConnection<EventLoop>::TCPConnection(const std::string& host, int port,
        bool use_tls,
        const std::string& ws_path,
        EventLoop& loop,
        const std::string& tls_ca_path)
        : client_(host, port, use_tls, tls_ca_path), loop_(loop), ws_path_(ws_path),
        last_activity_(std::chrono::steady_clock::now()) 
    {
        unsigned char rand_key[16];
        RAND_bytes(rand_key, sizeof(rand_key));
        
        /*
        unsigned char encoded[24];
        EVP_EncodeBlock(encoded, rand_key, sizeof(rand_key));
        ws_key_ = reinterpret_cast<char*>(encoded); // Sec-WebSocket-Key
        */

        // Base64 encode the random bytes
        // EVP_EncodeBlock output size = (input_size + 2) / 3 * 4
        unsigned char encoded[25]; // 24 bytes for base64 output + 1 for null terminator
        EVP_EncodeBlock(encoded, rand_key, sizeof(rand_key));
        encoded[24] = '\0';
        ws_key_ = std::string(reinterpret_cast<char*>(encoded), 24);
        
    }

    template <typename EventLoop> TCPConnection<EventLoop>::~TCPConnection() {
        if (client_.fd() != -1) {
            finalize_close(true);
        }
    }

    template <typename EventLoop> void TCPConnection<EventLoop>::start() {
        close_sent_ = false;
        close_received_ = false;
        message_opcode_ = 0;
        message_size_ = 0;
        ring_buffer_.consume(ring_buffer_.size());

        if (state_ != State::Disconnected)
            return;

        int ret = client_.connect_async();
        if (ret == -1) {
            close(errno);
            return;
        }

        state_ = (ret == 1)
            ? (client_.use_tls() ? State::TLSHandshake : State::WSHandshake)
            : State::Connecting;
        loop_.add_fd(client_.fd(), kListenWrite,
            [this](int fd, uint32_t ev) { handle_event(fd, ev); });
        
        if constexpr (uses_iouring) {
            loop_.register_connection(client_.fd(), this, std::bind(&TCPConnection<EventLoop>::io_uring_read_callback, this, std::placeholders::_1, std::placeholders::_2));
        } else {
            loop_.register_connection(client_.fd(), this);
        }
        
    }

    template <typename EventLoop> void TCPConnection<EventLoop>::close(int err) {
        if (state_ == State::Closed || state_ == State::Error ||
            state_ == State::Disconnected)
            return;

        if (err != 0) {
            // Abrupt close for errors: callback immediately, then finalize
            if (state_ == State::Open && !close_sent_) {
                send_close();
                close_sent_ = true;
            }
            state_ = State::Error;
            on_error_(err);
            finalize_close(true);
        }
        else {
            // Graceful close initiation: no immediate callback (wait for completion or
            // timeout)
            if (state_ == State::Open) {
                send_close();
                close_sent_ = true;
                state_ = State::Closing;
                closing_start_ = std::chrono::steady_clock::now();
                loop_.modify_fd(client_.fd(), kListenRead); // Switch to read-only
            }
            else if (state_ == State::Closing) {
                // Already in progress; no action
                return;
            }
            else {
                // Not applicable; silent return
                return;
            }
        }
    }

    template <typename EventLoop>
    void TCPConnection<EventLoop>::finalize_close(bool is_error) {
        message_size_ = 0;
        ring_buffer_.consume(ring_buffer_.size()); // Clear any remaining data

        // Graceful TCP shutdown
        int fd = client_.fd();
        if (fd != -1) {
            ::shutdown(fd, SHUT_RDWR); // Close both read/write halves
            ::close(fd);               // Release socket
        }
        client_.set_fd(-1);

        loop_.remove_fd(fd);
        loop_.unregister_connection(fd);

        // Set final state and call callback only if not already in Error (prevents
        // doubles)
        if (is_error && state_ != State::Error) {
            state_ = State::Error;
            on_error_(ETIMEDOUT); // Specific to timeout/abrupt force
        }
        else if (state_ != State::Error && state_ != State::Closed) {
            state_ = State::Closed;
            on_close_();
        }
    }

    template <typename EventLoop>
    void TCPConnection<EventLoop>::send_text(const std::string& msg) {
        send_ws_frame(msg.data(), msg.size(), 0x01); // text frame
    }

    template <typename EventLoop>
    void TCPConnection<EventLoop>::send_binary(const void* data, size_t len) {
        send_ws_frame(data, len, 0x02); // binary frame
    }

    template <typename EventLoop>
    void TCPConnection<EventLoop>::handle_event(int fd, uint32_t events) {
        if (UNLIKELY(events & (EventTypeCast(EventType::Error) |
            EventTypeCast(EventType::Hangup)))) {
            int err = 0;
            socklen_t len = sizeof(err);
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);
            close(err ? err : ECONNRESET);
            return;
        }

        if (UNLIKELY(state_ == State::Connecting &&
            (events & EventTypeCast(EventType::Writable)))) {
            int err = 0;
            socklen_t len = sizeof(err);
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);

            if (err == 0) {
                state_ = client_.use_tls() ? State::TLSHandshake : State::WSHandshake;
                handle_tls_handshake();
            }
            else {
                close(err);
            }
            return;
        }

        if (UNLIKELY(state_ == State::TLSHandshake)) {
            handle_tls_handshake();
            return;
        }

        if (state_ == State::WSHandshake || state_ == State::Open ||
            state_ == State::Closing) {
            if (!(events & EventTypeCast(EventType::Readable)))
                return;

            if constexpr (uses_iouring) {
                // Use io_uring's read_fd for zero-copy reads
                handle_iouring_read(fd);
            } else {
                // Use regular recv for epoll
                handle_regular_read(fd);
            }
        }
    }

    template <typename EventLoop>
    void TCPConnection<EventLoop>::handle_iouring_read(int fd)
    {
        if constexpr (uses_iouring) {
            loop_.read_fd(fd);
        }
    }

    template <typename EventLoop>
    void TCPConnection<EventLoop>::io_uring_read_callback(void *buffer, int size)
    {
        if constexpr (uses_iouring) {
            if (LIKELY(size > 0)) {
                ring_buffer_.reset_with_external_buffer(buffer, size);
                ring_buffer_.advance_tail(size);
                if (state_ == State::WSHandshake) {
                    parse_ws_handshake_response();
                } else {
                    parse_ws_frame();
                }
                last_activity_ = std::chrono::steady_clock::now();
            } 
            else if (size == 0 && state_ == State::Closing) {
                close_received_ = true;
                finalize_close(false); // normal close
            }
            else if (size < 0) {
                close(-size);
            }
            
            // Reload io_uring read request
            loop_.read_fd(client_.fd());
        }
    }

    template <typename EventLoop>
    void TCPConnection<EventLoop>::handle_regular_read(int fd)
    {
        while (true) {
            size_t avail;
            char* write_ptr = ring_buffer_.get_contiguous_write_ptr(avail);
            if (avail < kRecvBufferSize) {
                ring_buffer_.defragment_if_needed(kRecvBufferSize);
                write_ptr = ring_buffer_.get_contiguous_write_ptr(avail);
            }

            ssize_t ret = client_.recv(write_ptr, kRecvBufferSize, 0);
            if (LIKELY(ret > 0)) {
                ring_buffer_.advance_tail(ret);
                if (state_ == State::WSHandshake) {
                    parse_ws_handshake_response();
                }
                else {
                    parse_ws_frame();
                }
                last_activity_ = std::chrono::steady_clock::now();
            }
            else if (ret == -1 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break; // Drained
            }
            else {
                // Handle EOF or error
                if (ret == 0 && state_ == State::Closing) {
                    // Treat EOF as close acknowledgment
                    close_received_ = true;
                    finalize_close(false); // normal close
                }
                else {
                    close(ret < 0 ? errno : ECONNRESET);
                }
                break;
            }
        }
    }

    template <typename EventLoop>
    void TCPConnection<EventLoop>::handle_tls_handshake() {

        int ret = client_.tls_handshake();

        if (ret == 1) {
            state_ = State::WSHandshake;
            handle_ws_handshake();
            loop_.modify_fd(client_.fd(), kListenRead);
        }
        else if (ret == 0) {
            loop_.modify_fd(client_.fd(), kListenReadWrite);
        }
        else {
            int err = SSL_get_error(client_.tls(), ret);
            close(err);
        }
    }

    template <typename EventLoop>
    void TCPConnection<EventLoop>::handle_ws_handshake() {
        std::string host = client_.host();
        if (client_.port() != 443 && client_.port() != 80)
            host += ":" + std::to_string(client_.port());

        std::string req = "GET " + ws_path_ + " HTTP/1.1\r\n" + "Host: " + host +
            "\r\n" + "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            "Sec-WebSocket-Key: " + ws_key_ + "\r\n" +
            "Sec-WebSocket-Version: 13\r\n\r\n";
        client_.send_all(req.data(), req.size(), 0);
    }

    template <typename EventLoop>
    void TCPConnection<EventLoop>::parse_ws_handshake_response() {
        const size_t max_buffer_size = 8192; // Prevent DoS
        size_t used = ring_buffer_.size();
        if (used > max_buffer_size) {
            close(EMSGSIZE);
            return;
        }

        const char* span1, * span2;
        size_t len1, len2;
        ring_buffer_.get_read_spans(span1, len1, span2, len2);

        std::string header_str;
        header_str.reserve(len1 + len2);
        header_str.append(span1, len1);
        header_str.append(span2, len2);

        size_t end = header_str.find("\r\n\r\n");
        if (end == std::string::npos)
            return; // wait for more
        end += 4;

        if (used > end) {
            close(EPROTO); // Body present in WS handshake
            return;
        }
        
        // Compute expected Sec-WebSocket-Accept
        std::string magic = ws_key_ + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        unsigned char digest[SHA_DIGEST_LENGTH];
        SHA1(reinterpret_cast<const unsigned char*>(magic.data()), magic.size(), digest);

        /*
        unsigned char encoded[28];
        EVP_EncodeBlock(encoded, digest, SHA_DIGEST_LENGTH);
        const char* expected_accept = reinterpret_cast<char*>(encoded);
        size_t expected_len = strlen(expected_accept);
        */
        // Use a std::string directly for the base64 encoded value
        unsigned char encoded[40] = {0}; // Plenty of space
        size_t encoded_len = EVP_EncodeBlock(encoded, digest, SHA_DIGEST_LENGTH);
        std::string expected_accept_temp(reinterpret_cast<char*>(encoded), encoded_len);
        const char* expected_accept = expected_accept_temp.c_str();
        size_t expected_len = strlen(expected_accept);

        // Parse headers
        std::string headers = header_str.substr(0, end);
        size_t pos = 0, line_count = 0;
        bool found_101 = false, found_upgrade = false, found_connection = false, found_version = false;
        std::string actual_accept_str;
        while (pos < headers.size() && line_count++ < 20) {
            size_t next = headers.find("\r\n", pos);
            if (next == std::string::npos)
                break;
            size_t line_size = next - pos;
            if (line_size == 0)
                break; // End of headers
            std::string line = headers.substr(pos, line_size);

            if (pos == 0) {
                if (line.find("HTTP/1.1 101 Switching Protocols") != 0) {
                    close(EBADMSG);
                    return;
                }
                found_101 = true;
            }
            else {
                size_t colon = line.find(':');
                if (colon == std::string::npos) {
                    close(EBADMSG);
                    return;
                }
                std::string key = line.substr(0, colon);
                std::string value = line.substr(colon + 1);
                // Trim whitespace from both ends
                key.erase(0, key.find_first_not_of(" \t"));
                key.erase(key.find_last_not_of(" \t") + 1);
                value.erase(0, value.find_first_not_of(" \t"));
                value.erase(value.find_last_not_of(" \t") + 1);

                if (key.size() == 7 && strncasecmp(key.c_str(), "upgrade", 7) == 0 &&
                    value.size() == 9 &&
                    strncasecmp(value.c_str(), "websocket", 9) == 0) {
                    found_upgrade = true;
                }

                if (key.size() == 10 && strncasecmp(key.c_str(), "connection", 10) == 0 &&
                    value.size() == 7 && strncasecmp(value.c_str(), "upgrade", 7) == 0) {
                    found_connection = true;
                }
                if (key.size() == 22 &&
                    strncasecmp(key.c_str(), "sec-websocket-version", 22) == 0 &&
                    value.size() == 2 && strncmp(value.c_str(), "13", 2) == 0) {
                    found_version = true;
                }
                if (strcasecmp(key.c_str(), "sec-websocket-accept") == 0) {
                    actual_accept_str = value;
                }
            }
            pos = next + 2;
        }

        size_t actual_accept_len = actual_accept_str.size();
        const char* actual_accept = actual_accept_str.c_str();

        if (line_count >= 20) {
            close(EMSGSIZE);
            return;
        }

        // Do not require found_version (Sec-WebSocket-Version) for handshake
        // validation
        if (found_101 && found_upgrade && found_connection &&
            !actual_accept_str.empty() && actual_accept_len == expected_len &&
            CRYPTO_memcmp(actual_accept, expected_accept, actual_accept_len) == 0) {
            state_ = State::Open;
            on_connect_(true);
            ring_buffer_.consume(end);
            
            if constexpr (uses_iouring) {
                loop_.remove_poll(client_.fd());
                handle_iouring_read(client_.fd());
            } else {
                loop_.modify_fd(client_.fd(), kListenRead);
            }
        }
        else {
            close(EBADMSG);
        }
    }

    template <typename EventLoop> void TCPConnection<EventLoop>::parse_ws_frame() {
        if (ring_buffer_.size() > kMaxBufferSize) {
            close(EMSGSIZE);
            return;
        }

        while (ring_buffer_.size() >= 2) {
            const char* span1, * span2;
            size_t len1, len2;
            ring_buffer_.get_read_spans(span1, len1, span2, len2);
            size_t total_size = len1 + len2;

            auto get_byte = [&](size_t pos) -> unsigned char {
                if (pos < len1)
                    return static_cast<unsigned char>(span1[pos]);
                else
                    return static_cast<unsigned char>(span2[pos - len1]);
            };

            unsigned char byte1 = get_byte(0);
            unsigned char byte2 = get_byte(1);

            bool fin = (byte1 & 0x80) != 0;
            uint8_t rsv = (byte1 & 0x70) >> 4;
            uint8_t opcode = byte1 & 0x0F;
            bool masked = (byte2 & 0x80) != 0;
            uint64_t payload_len = byte2 & 0x7F;
            size_t header_len = 2;

            if (UNLIKELY(rsv != 0)) { // RSV must be 0 without extensions
                close(EPROTO);
                return;
            }

            if (UNLIKELY(opcode == 0x3 || opcode == 0x4 || opcode == 0x5 ||
                opcode == 0x6 || opcode == 0x7 || opcode == 0xB ||
                opcode == 0xC || opcode == 0xD || opcode == 0xE ||
                opcode == 0xF)) { // Reserved opcodes
                close(EPROTO);
                return;
            }

            // payload: 0-125 (actual), 126 (next 2b is length), 127 (next 8b is length)
            // - respect endianness
            if (payload_len == 126) {
                if (total_size < header_len + 2)
                    break;
                header_len += 2;
                payload_len = (static_cast<uint64_t>(get_byte(2)) << 8) |
                    static_cast<uint64_t>(get_byte(3));
            }
            else if (payload_len == 127) {
                if (total_size < header_len + 8)
                    break;
                header_len += 8;
                payload_len = 0;
                for (int i = 0; i < 8; ++i) {
                    payload_len =
                        (payload_len << 8) | static_cast<uint64_t>(get_byte(2 + i));
                }
            }

            if (masked) { // Server frames must not be masked
                close(EPROTO);
                return;
            }

            if (payload_len > kMaxPayloadSize) { // Per-frame limit
                close(EMSGSIZE);
                return;
            }

            if (total_size < header_len + payload_len)
                break; // Incomplete payload

            // Consume header first to position payload at the front
            ring_buffer_.consume(header_len);

            // Refresh spans, now payload is at the beginning
            ring_buffer_.get_read_spans(span1, len1, span2, len2);

            // Control frame validation (opcode 8-10): FIN=1, payload <126, not
            // fragmented
            if (opcode >= 0x08 && opcode <= 0x0A) {
                if (!fin || payload_len > 125) {
                    close(EPROTO);
                    return;
                }

                // Copy small payload to stack buffer
                char control_payload[125] = {};
                size_t cp = 0;
                if (len1 > 0) {
                    size_t take = std::min(payload_len, len1);
                    memcpy(control_payload, span1, take);
                    cp += take;
                }
                if (cp < payload_len && len2 > 0) {
                    memcpy(control_payload + cp, span2, payload_len - cp);
                }

                if (opcode == 0x08) { // Close
                    close_received_ = true;

                    if (payload_len >= 2) {
                        uint16_t code = (static_cast<uint16_t>(
                            static_cast<unsigned char>(control_payload[0]))
                            << 8) |
                            static_cast<uint16_t>(
                                static_cast<unsigned char>(control_payload[1]));
                        if (code < 1000 || code == 1004 || code == 1005 || code == 1006 ||
                            (code > 1011 && code < 3000)) {
                            close(EPROTO);
                            return;
                        }
                        // Validate UTF-8 reason if payload >2 (optional)
                        if (payload_len > 2 &&
                            !simdutf::validate_utf8(control_payload + 2, payload_len - 2)) {
                            close(EPROTO);
                            return;
                        }
                    }

                    if (!close_sent_) {
                        send_ws_frame(control_payload, payload_len, 0x08);
                        close_sent_ = true;
                    }

                    ring_buffer_.consume(payload_len);

                    if (state_ == State::Open) {
                        // Peer initiated; start our closing
                        state_ = State::Closing;
                        closing_start_ = std::chrono::steady_clock::now();
                        if constexpr (uses_iouring) {
                            loop_.remove_fd(client_.fd());
                        } else {
                            loop_.modify_fd(client_.fd(), kListenRead);
                        }
                        
                    }
                    else if (state_ == State::Closing) {
                        // Handshake complete: finalize as normal
                        finalize_close();
                    }

                    continue;                  // Control frames don't break data processing
                }
                else if (opcode == 0x09) { // Ping
                    send_ws_frame(control_payload, payload_len, 0x0A); // Pong
                }
                else if (opcode == 0x0A) {                         // Pong
                    // Ignore
                }

                ring_buffer_.consume(payload_len);
                continue;
            }

            if (state_ == State::Closing) {
                close(EPROTO);
                return;
            }

            // Data frame (opcode 1-2 or 0 continuation)
            if (opcode == 0x01 || opcode == 0x02 || opcode == 0x00) {
                if (opcode == 0x00 && message_opcode_ == 0) { // Continuation without start
                    close(EPROTO);
                    return;
                }
                else if (opcode != 0x00 && message_opcode_ != 0) { // New data during fragmentation
                    close(EPROTO);
                    return;
                }

                if (opcode == 0x00) {
                    // Continuation frame: append to message_buffer_
                    size_t old_size = message_size_;
                    if (old_size + payload_len > kMaxMessageSize) {
                        close(EMSGSIZE);
                        return;
                    }
                    char* dest = message_buffer_ + old_size;
                    if (len1 >= payload_len) {
                        memcpy(dest, span1, payload_len);
                    }
                    else {
                        memcpy(dest, span1, len1);
                        memcpy(dest + len1, span2, payload_len - len1);
                    }
                    message_size_ += payload_len;
                }
                else {
                    // New data frame
                    bool is_text = (opcode == 0x01);
                    if (fin) {
                        // Single-frame data: try zero-copy
                        bool is_split = (len1 < payload_len);
                        if (is_split) {
                            ring_buffer_.force_defrag();
                            ring_buffer_.get_read_spans(span1, len1, span2, len2); // Now contiguous
                        }
                        if (is_text && !simdutf::validate_utf8(span1, payload_len)) {
                            close(EPROTO);
                            return;
                        }
                        on_message_(span1, payload_len, is_text);
                    }
                    else {
                        // Start of fragmented message: copy to message_buffer_
                        if (payload_len > kMaxMessageSize) {
                            close(EMSGSIZE);
                            return;
                        }
                        if (len1 >= payload_len) {
                            memcpy(message_buffer_, span1, payload_len);
                        }
                        else {
                            memcpy(message_buffer_, span1, len1);
                            memcpy(message_buffer_ + len1, span2, payload_len - len1);
                        }
                        message_size_ = payload_len;
                        message_opcode_ = opcode;
                    }
                }

                if (opcode == 0x00 && fin) {
                    uint8_t effective_opcode = message_opcode_;
                    bool is_text = (effective_opcode == 0x01);
                    if (is_text && !simdutf::validate_utf8(message_buffer_, message_size_)) {
                        close(EPROTO);
                        return;
                    }
                    on_message_(message_buffer_, message_size_, is_text);
                    message_size_ = 0;
                    message_opcode_ = 0;
                }

                ring_buffer_.consume(payload_len);
            }
            else {
                close(EPROTO);
                return;
            }
        }
    }

    template <typename EventLoop>
    void TCPConnection<EventLoop>::send_ws_frame(const void* data, size_t len, uint8_t opcode, bool fin, uint8_t rsv) {
        // Allow control frames (opcode >= 0x08) in Closing state for echo/responses
        if (state_ != State::Open && (state_ != State::Closing || opcode < 0x08))
            return;

        if (UNLIKELY(opcode == 0x3 || opcode == 0x4 || opcode == 0x5 ||
            opcode == 0x6 || opcode == 0x7 || opcode == 0xB ||
            opcode == 0xC || opcode == 0xD || opcode == 0xE ||
            opcode == 0xF)) { // Reserved opcodes
            close(EPROTO);
            return;
        }

        if (opcode >= 0x08 &&
            opcode <= 0x0A) {      // Control frame validation (opcode 8-10): FIN=1,
            // payload <126, not fragmented
            if (!fin || len > 125) { // Must have FIN=1, payload <=125
                close(EPROTO);
                return;
            }
            if (opcode == 0x08 && len >= 2) { // Close
                uint16_t code = (static_cast<uint16_t>(
                    reinterpret_cast<const unsigned char*>(data)[0])
                    << 8) |
                    static_cast<uint16_t>(
                        reinterpret_cast<const unsigned char*>(data)[1]);
                if (code < 1000 || code == 1004 || code == 1005 || code == 1006 ||
                    (code > 1011 && code < 3000)) {
                    close(EPROTO);
                    return;
                }
            }
        }

        if (len > kMaxMessageSize) {
            close(EMSGSIZE);
            return;
        }

        if (rsv > 0x7) {
            close(EPROTO);
            return;
        }

        unsigned char header[14] = {};
        int header_len = 2;
        header[0] = (fin ? 0x80 : 0x00) | (rsv << 4) | opcode; // FIN(1)|RSV(3)|Opcode(4)
        if (len < 126) {
            header[1] = static_cast<unsigned char>(len) | 0x80; // Mask(1)|PayloadLen(7)
        }
        else if (len <= 65535) {
            header[1] = 126 | 0x80;
            header[2] = (len >> 8) & 0xFF;
            header[3] = len & 0xFF;
            header_len += 2;
        }
        else {
            header[1] = 127 | 0x80;
            for (int i = 7; i >= 0; --i) {
                header[2 + 7 - i] = (len >> (i * 8)) & 0xFF;
            }
            header_len += 8;
        }

        // Generate masking key
        unsigned char mask[4];
        if (RAND_bytes(mask, sizeof(mask)) != 1) {
            close(EPROTO);
            return;
        }
        memcpy(header + header_len, mask, 4);
        header_len += 4;

        // Mask payload TODO: zero-copy mask
        char* payload = nullptr;
        size_t payload_len = 0;
        std::vector<char> masked;
        if (len > 0) {
            masked.resize(len);
            const unsigned char* udata = reinterpret_cast<const unsigned char*>(data);
            for (size_t i = 0; i < len; ++i) {
                masked[i] = udata[i] ^ mask[i % 4];
            }
            payload = masked.data();
            payload_len = len;
        }

        if constexpr (uses_iouring) {
            send_frame_iouring(header, header_len, payload, payload_len);
        } else {
            send_frame_regular(header, header_len, payload, payload_len);
        }

    }

    template <typename EventLoop>
    void TCPConnection<EventLoop>::send_frame_iouring(unsigned char* header, int header_len, char* payload, size_t payload_len)
    {
        if constexpr (uses_iouring) {
            loop_.write_fd(client_.fd(), header, header_len);
            if (payload_len>0)
                loop_.write_fd(client_.fd(), payload, payload_len);

        }
    }

    template <typename EventLoop>
    void TCPConnection<EventLoop>::send_frame_regular(unsigned char* header, int header_len, char* payload, size_t payload_len)
    {
        // Prepare iovec for header
        struct iovec iov[2];
        iov[0].iov_base = header;
        iov[0].iov_len = header_len;
        if (payload_len > 0) {
            iov[1].iov_base = payload;
            iov[1].iov_len = payload_len;
        }
        ssize_t ret = client_.send_all(iov, payload_len > 0 ? 2 : 1, 0);
        if (ret < 0) {
            close(errno);
        }
    }


    template <typename EventLoop> 
    void TCPConnection<EventLoop>::send_close() 
    {
        // Send close with code 1000 (normal closure), no reason
        uint16_t code = htons(1000);
        unsigned char close_payload[2];
        std::memcpy(close_payload, &code, 2);
        send_ws_frame(close_payload, sizeof(close_payload), 0x08);
    }

    template <typename EventLoop> 
    void TCPConnection<EventLoop>::send_ping() 
    {
        send_ws_frame(nullptr, 0, 0x09); // Empty ping
    }

    template <typename EventLoop> 
    void TCPConnection<EventLoop>::check_idle() 
    {
        auto now = std::chrono::steady_clock::now();
        auto idle_duration =
            std::chrono::duration_cast<std::chrono::seconds>(now - last_activity_);

        if (state_ == State::Closing) {
            auto close_duration =
                std::chrono::duration_cast<std::chrono::seconds>(now - closing_start_);
            if (close_duration > kCloseTimeout) {
                finalize_close(true);
            }
        }
        else if (state_ == State::Open) {
            if (idle_duration > kIdleThreshold) {
                send_ping();
                last_activity_ = now;
            }
            if (idle_duration > kTimeoutThreshold) {
                close(ETIMEDOUT);
            }
        }
    }

} // end of namespace network

template class network::TCPConnection<network::EventLoop<network::EpollPolicy>>;
template class network::TCPConnection<network::EventLoop<network::IOuringPolicy>>;