#pragma once

#include <atomic>
#include <functional>
#include <mutex>
#include <queue>
#include <stdexcept>
#include <sys/eventfd.h>
#include <sys/timerfd.h>
#include <unordered_map>
#include <vector>

#include "IOPolicy.h"
#include "EpollPolicy.h"
#include "IOuringPolicy.h"

namespace network {

// forward declaration
template <typename EventLoopType> 
class TCPConnection;

template <IOPolicyConcept Policy>
class EventLoop
{
public:
    
    enum class CommandType { 
        Add, 
        Modify, 
        Remove, 
        Register, 
        Unregister,
        Read, // For io_uring read operations
        Write // For io_uring write operations 
    };

    struct Command {
        CommandType type;
        int fd;
        uint32_t events;                            // for Add/Modify
        std::function<void(int, uint32_t)> handler; // for Add
        TCPConnection<EventLoop>* conn = nullptr;   // for Register/Unregister

        // For Read/Write commands (io_uring specific)
        int buffer_id = 0;  // fixed buffer index
        int size = 0; // for write, how many bytes have been written into the fixed buffer
        std::function<void(void*, int)> io_callback; // for read/write completion
    };
    
    // It is a chain reaction: add_fd, motify_fd, remove_fd, register_connection, unregister_connection
    // will create events to the notifer_fd_, notifier_fd_'s event handler callback will add, modify, remove 
    // the fd to/from io_policy's interest list
    //
    explicit EventLoop(Policy policy = Policy()) : io_policy_(std::move(policy)) 
    {
        notifier_fd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (notifier_fd_ == -1) {
            throw std::runtime_error("Failed to create eventfd: " +
                std::string(strerror(errno)));
        }
        io_policy_.add(notifier_fd_,
            static_cast<uint32_t>(Event::PollEventType::Readable));
        handlers_[notifier_fd_] = [this](int, uint32_t) {
            process_commands();
            clear_notifier();
        };
    }

    ~EventLoop() 
    {
        if (notifier_fd_ != -1) {
            ::close(notifier_fd_);
        }
    }

    void add_fd(int fd, uint32_t events, std::function<void(int, uint32_t)> handler) 
    {
        Command cmd;
        cmd.type = CommandType::Add;
        cmd.fd = fd;
        cmd.events = events;
        cmd.handler = std::move(handler);
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            command_queue_.push(std::move(cmd));
        }
        notify();
    }

    void modify_fd(int fd, uint32_t events) 
    {
        Command cmd;
        cmd.type = CommandType::Modify;
        cmd.fd = fd;
        cmd.events = events;
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            command_queue_.push(std::move(cmd));
        }
        notify();
    }

    void remove_fd(int fd) 
    {
        Command cmd;
        cmd.type = CommandType::Remove;
        cmd.fd = fd;
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            command_queue_.push(std::move(cmd));
        }
        notify();
    }

    void register_connection(int fd, TCPConnection<EventLoop>* conn, std::function<void(void*, int)> callback = nullptr) 
    {
        Command cmd;
        cmd.type = CommandType::Register;
        cmd.fd = fd;
        cmd.conn = conn;
        cmd.io_callback = std::move(callback);
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            command_queue_.push(std::move(cmd));
        }
        notify();
    }

    void unregister_connection(int fd) 
    {
        Command cmd;
        cmd.type = CommandType::Unregister;
        cmd.fd = fd;
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            command_queue_.push(std::move(cmd));
        }
        notify();
    }

    template<typename T = Policy>
    typename std::enable_if_t<std::is_same_v<T, IOuringPolicy>, void>
    remove_poll(int fd)
    {
        handlers_.erase(fd);
        io_policy_.remove(fd);
    }

    template<typename T = Policy>
    typename std::enable_if_t<std::is_same_v<T, IOuringPolicy>, void>
    read_fd(int fd)
    {
        int buffer_id = io_policy_.get_free_buffer();
        if (buffer_id < 0) return;
        io_policy_.prepare_read_event(fd, buffer_id);
    }

    template <typename T = Policy>
    typename std::enable_if_t<std::is_same_v<T, IOuringPolicy>, void>
    write_fd(int fd, const void* data, size_t size)
    {
        int buffer_id = io_policy_.get_free_buffer();
        if (buffer_id < 0) return;
        void* dest = io_policy_.get_buffer(buffer_id);
        memcpy(dest, data, size);
        io_policy_.prepare_write_event(fd, buffer_id, size);
    }


    void run() 
    {
        try {
            ready_events_.reserve(network::kMaxEvents);
            while (!alerted_.load(std::memory_order_acquire)) {
                ready_events_.clear();
                int nfds = io_policy_.wait(ready_events_, 5000);
                if (nfds < 0) {
                    if (errno == EINTR)
                        continue;
                    throw std::runtime_error("Runtime error in event loop wait");
                }

                if (nfds == 0) {
                    //std::cout << "[DEBUG] No events ready" << std::endl;
                    for (auto& conn_pair : connections_) {
                        
                        conn_pair.second->check_idle();
                    }
                }

                for (const auto& event : ready_events_) {
                     switch (event.type) {
                        case Event::EventType::Poll: {
                            auto it = handlers_.find(event.fd);
                            if (it != handlers_.end()) {
                                it->second(event.fd, event.events);
                            }
                            break;
                        }
                        case Event::EventType::Read: {
                            if constexpr (std::is_same_v<Policy, IOuringPolicy>) {
                                auto it = readCB_.find(event.fd);
                                if (it != readCB_.end()) {
                                    void* buf = io_policy_.get_buffer(event.buffer_id);
                                    it->second(buf, event.size);
                                    io_policy_.release_buffer(event.buffer_id);
                                }
                            }
                            break;
                        }
                        case Event::EventType::Write: {
                            if constexpr (std::is_same_v<Policy, IOuringPolicy>) {
                                io_policy_.release_buffer(event.buffer_id);
                            }
                            break;
                        }
                    }
                }

                if constexpr (std::is_same_v<Policy, IOuringPolicy>) {
                    io_policy_.flush();
                }
            }
            alerted_.store(false, std::memory_order_release);
        } catch (const std::exception& e) {
            std::cerr << "Exception in event loop: " << e.what() << std::endl;
            throw; // Re-throw to maintain the original behavior
        } catch (...) {
            std::cerr << "Unknown exception in event loop" << std::endl;
            throw;
        }
        
    }

    void stop() 
    {
        alerted_.store(true, std::memory_order_release);
        notify();
    }

    void schedule(std::chrono::milliseconds delay, std::function<void()> cb) 
    {
        int timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
        if (timer_fd == -1) {
            throw std::runtime_error("Failed to create timerfd: " +
                std::string(strerror(errno)));
        }

        struct timespec ts;
        ts.tv_sec = delay.count() / 1000;
        ts.tv_nsec = (delay.count() % 1000) * 1000000;

        struct itimerspec its;
        its.it_interval.tv_sec = 0;
        its.it_interval.tv_nsec = 0;
        its.it_value = ts;

        if (timerfd_settime(timer_fd, 0, &its, nullptr) == -1) {
            ::close(timer_fd);
            throw std::runtime_error("Failed to set timerfd: " +
                std::string(strerror(errno)));
        }

        add_fd(timer_fd, static_cast<uint32_t>(Event::PollEventType::Readable),
            [this, timer_fd, cb = std::move(cb)](int fd, uint32_t) {
                uint64_t exp;
                read(fd, &exp, sizeof(exp)); // Drain the timer
                cb();
                remove_fd(timer_fd);
                ::close(timer_fd);
            });
    }

private:
	Policy io_policy_;
	std::unordered_map<int, std::function<void(int, uint32_t)>> handlers_;
	std::unordered_map<int, TCPConnection<EventLoop>*> connections_;
    std::unordered_map<int, std::function<void(void*, int)>> readCB_; // key is fd
	std::vector<Event> ready_events_;
	std::atomic<bool> alerted_{false};
	std::queue<Command> command_queue_;
	std::mutex queue_mutex_;

	int notifier_fd_ = -1;

	void notify() 
	{
		uint64_t val = 1;
		if (write(notifier_fd_, &val, sizeof(val)) == -1 && errno != EAGAIN) {
			std::cerr << "Notify failed: " << strerror(errno) << std::endl;
		}
	}

	void clear_notifier() 
	{
		uint64_t val;
		while (read(notifier_fd_, &val, sizeof(val)) > 0) {
		}
	}

    void process_commands() 
    {
        std::queue<Command> local;
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            std::swap(local, command_queue_);
        }

        while (!local.empty()) {
            auto cmd = std::move(local.front());
            switch (cmd.type) {
            case CommandType::Add:
                io_policy_.add(cmd.fd, cmd.events);
                handlers_[cmd.fd] = std::move(cmd.handler);
                break;
            case CommandType::Modify:
                if (handlers_.find(cmd.fd) != handlers_.end()) {
                    io_policy_.modify(cmd.fd, cmd.events);
                }
                break;
            case CommandType::Remove:
                if (handlers_.find(cmd.fd) != handlers_.end()) {
                    handlers_.erase(cmd.fd);
                    io_policy_.remove(cmd.fd);
                }
                break;
            case CommandType::Register:
                connections_[cmd.fd] = cmd.conn;
                readCB_[cmd.fd] = std::move(cmd.io_callback);
                break;
            case CommandType::Unregister:
                connections_.erase(cmd.fd);
                readCB_.erase(cmd.fd);
                break;
            case CommandType::Read:
                if constexpr (std::is_same_v<Policy, IOuringPolicy>) {
                    io_policy_.prepare_read_event(cmd.fd, cmd.buffer_id);
                }
                break;
            case CommandType::Write:
                if constexpr (std::is_same_v<Policy, IOuringPolicy>) {
                    io_policy_.prepare_write_event(cmd.fd, cmd.buffer_id, cmd.size);
                }
                break;
            }

            local.pop();
        }
        if constexpr (std::is_same_v<Policy, IOuringPolicy>) {
            io_policy_.flush();
        }
    }
};

} // end of namespace network