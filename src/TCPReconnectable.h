#pragma once

#include "TCPConnection.h"

#include <chrono>
#include <functional>
#include <memory>
#include <random>

namespace network {

template <typename EventLoop> 
class ReconnectableConnection
{
public:

    ReconnectableConnection(
        const std::string& host, int port, bool use_tls,
        const std::string& ws_path, EventLoop& loop,
        const std::string& tls_ca_path = "/etc/ssl/certs/ca-certificates.crt")
        : host_(host), port_(port), use_tls_(use_tls), ws_path_(ws_path),
        loop_(loop), tls_ca_path_(tls_ca_path) 
    {

    }

    void start() {
        if (!conn_) {
            create_connection();
        }
        if (conn_->state() == State::Disconnected)
            conn_->start();
    }

    void close(int err) {
        if (conn_)
            conn_->close(err);
    }

    State state() const { return conn_ ? conn_->state() : State::Disconnected; }

    using ConnectCallback = std::function<void(bool success)>;
    using MessageCallback =
        std::function<void(const char* data, size_t len, bool is_text)>;
    using ErrorCallback = std::function<void(int err)>;
    using CloseCallback = std::function<void()>;

    void set_on_connect(ConnectCallback cb) { user_on_connect_ = std::move(cb); }
    void set_on_message(MessageCallback cb) { user_on_message_ = std::move(cb); }
    void set_on_error(ErrorCallback cb) { user_on_error_ = std::move(cb); }
    void set_on_close(CloseCallback cb) { user_on_close_ = std::move(cb); }

    void send_text(const std::string& msg) {
        if (conn_)
            conn_->send_text(msg);
    }
    void send_binary(const void* data, size_t len) {
        if (conn_)
            conn_->send_binary(data, len);
    }
    void set_reconnect_options(bool enable, int max_retries = 5, double backoff_factor = 2.0,
        std::chrono::seconds max_backoff = std::chrono::seconds(30)) {
        enable_reconnect_ = enable;
        max_retries_ = max_retries;
        backoff_factor_ = backoff_factor;
        max_backoff_ = max_backoff;
    }

private:
    std::string host_;
    int port_;
    bool use_tls_;
    std::string ws_path_;
    EventLoop& loop_;

    std::unique_ptr<TCPConnection<EventLoop>> conn_;
    std::string tls_ca_path_;

    // User callbacks
    ConnectCallback user_on_connect_ = [](bool) {};
    MessageCallback user_on_message_ = [](const char*, size_t, bool) {};
    ErrorCallback user_on_error_ = [](int) {};
    CloseCallback user_on_close_ = []() {};

    // Reconnect config
    bool enable_reconnect_ = false;
    int max_retries_ = 5;
    double backoff_factor_ = 2.0;
    std::chrono::seconds max_backoff_{30};
    int current_retries_ = 0;

    void create_connection() {
        conn_ = std::make_unique<TCPConnection<EventLoop>>(
            host_, port_, use_tls_, ws_path_, loop_, tls_ca_path_);

        conn_->set_on_connect([this](bool success) {
            if (success)
                current_retries_ = 0;
            user_on_connect_(success);
            });

        conn_->set_on_message(user_on_message_);

        conn_->set_on_error([this](int err) {
            user_on_error_(err);
            if (enable_reconnect_)
                schedule_reconnect();
            });

        conn_->set_on_close([this]() {
            user_on_close_();
            if (enable_reconnect_)
                schedule_reconnect();
            });
    }

    void schedule_reconnect() {
        if (current_retries_ >= max_retries_) {
            user_on_error_(ECONNREFUSED);
            return;
        }

        current_retries_++;
        auto backoff = std::chrono::seconds(
            static_cast<int>(std::pow(backoff_factor_, current_retries_ - 1)));
        if (backoff > max_backoff_)
            backoff = max_backoff_;

        // Jitter to avoid thundering herd
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_real_distribution<> dis(0.1, 0.2);
        auto jitter = std::chrono::milliseconds(
            static_cast<int>(backoff.count() * 1000 * dis(gen)));
        auto total_delay =
            std::chrono::duration_cast<std::chrono::milliseconds>(backoff) + jitter;

        // Finalize old connection
        conn_->close(0);
        conn_.reset();

        loop_.schedule(total_delay, [this]() {
            create_connection();
            start();
            });
    }

};

} // end of namespace network