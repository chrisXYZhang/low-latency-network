#pragma once

#include <liburing.h>
#include <memory>
#include <unordered_map>
#include <vector>
#include <cstring>
#include <stdexcept>
#include <iostream>
#include <sys/eventfd.h>
#include <poll.h>
#include "IOPolicy.h"

namespace network {

class IOuringPolicy {
public:
    static constexpr size_t kRingSize = 256;
    static constexpr size_t kFixedBufferSize = 4096;
    static constexpr size_t kNumBuffers = 64;

    struct UserData {
        int fd;
        uint32_t events;
        enum class OpType {
            POLL,
            READ,
            WRITE
        };
        OpType op_type;
        int buffer_id;
        int pool_index;  // Track which pool slot this came from
    };

    IOuringPolicy(size_t ring_size = kRingSize, 
                 size_t buffer_size = kFixedBufferSize, 
                 size_t num_buffers = kNumBuffers) 
        : ring_size_(ring_size), buffer_size_(buffer_size), num_buffers_(num_buffers) {
        
        // Initialize io_uring
        struct io_uring_params params;
        memset(&params, 0, sizeof(params));
        params.flags = 0;

        int init_ret = io_uring_queue_init_params(ring_size_, &ring_, &params);
        if (init_ret < 0) {
            throw std::runtime_error("Failed to initialize io_uring: " +
                std::string(strerror(-init_ret)));
        }

        // Register fixed buffers
        buffers_.resize(num_buffers_ * buffer_size_);
        iov_.resize(num_buffers_);
        
        for (size_t i = 0; i < num_buffers_; i++) {
            iov_[i].iov_base = buffers_.data() + (i * buffer_size_);
            iov_[i].iov_len = buffer_size_;
        }

        int reg_ret = io_uring_register_buffers(&ring_, iov_.data(), num_buffers_);
        if (reg_ret < 0) {
            io_uring_queue_exit(&ring_);
            throw std::runtime_error("Failed to register buffers: " +
                std::string(strerror(-reg_ret)));
        }

        free_buffers_.reserve(num_buffers_);
        for (size_t i = 0; i < num_buffers_; i++) {
            free_buffers_.push_back(i);
        }

        user_data_pool_.resize(kRingSize);
        free_user_data_.reserve(kRingSize);
        for (size_t i=0; i<kRingSize; i++) {
            user_data_pool_[i].pool_index = i;
            free_user_data_.push_back(i);
        }

    }

    ~IOuringPolicy() {
        if (ring_.ring_fd > 0) {
            io_uring_queue_exit(&ring_);
        }
    }

    IOuringPolicy(IOuringPolicy&& other) noexcept
        : ring_(other.ring_), 
        ring_size_(other.ring_size_), 
        buffer_size_(other.buffer_size_), 
        num_buffers_(other.num_buffers_), 
        buffers_(std::move(other.buffers_)),
        iov_(std::move(other.iov_)),
        free_buffers_(std::move(other.free_buffers_)),
        fd_to_data_(std::move(other.fd_to_data_)),
        user_data_pool_(std::move(other.user_data_pool_)),
        free_user_data_(std::move(other.free_user_data_))
    {
        // Properly transfer the io_uring structure
        std::memcpy(&ring_, &other.ring_, sizeof(io_uring));
        
        // Create a clean, invalid state for the source
        std::memset(&other.ring_, 0, sizeof(io_uring));
        
        // Mark other as moved-from
        other.ring_size_ = 0;
        other.buffer_size_ = 0;
        other.num_buffers_ = 0;
    }

    IOuringPolicy& operator=(IOuringPolicy&& other) noexcept
    {
        if (this == &other)
        return *this;
        
        // Clean up existing io_uring if needed
        if (ring_.ring_fd > 0) {
            io_uring_queue_exit(&ring_);
        }
        
        // Move all members
        ring_size_ = other.ring_size_;
        buffer_size_ = other.buffer_size_;
        num_buffers_ = other.num_buffers_;
        buffers_ = std::move(other.buffers_);
        iov_ = std::move(other.iov_);
        free_buffers_ = std::move(other.free_buffers_);
        fd_to_data_ = std::move(other.fd_to_data_);
        user_data_pool_ = std::move(other.user_data_pool_);
        free_user_data_ = std::move(other.free_user_data_);
        
        // Properly transfer the io_uring structure
        std::memcpy(&ring_, &other.ring_, sizeof(io_uring));
        
        // Create a clean, invalid state for the source
        std::memset(&other.ring_, 0, sizeof(io_uring));
        
        // Mark other as moved-from
        other.ring_size_ = 0;
        other.buffer_size_ = 0;
        other.num_buffers_ = 0;
        
        return *this;
    }

    void add(int fd, uint32_t events) {
        prepare_poll_event(fd, events);
        pending_sqes_++;
    }

    void modify(int fd, uint32_t events) {
        auto it = fd_to_data_.find(fd);
        if (it != fd_to_data_.end()) {
            struct io_uring_sqe *sqe = io_uring_get_sqe(&ring_);
            if (!sqe) {
                throw std::runtime_error("Failed to get SQE for poll cancel");
            }
            io_uring_prep_poll_remove(sqe, (__u64)(uintptr_t)it->second);
            fd_to_data_.erase(it);

            prepare_poll_event(fd, events);
            pending_sqes_++;
        }
    }

    void remove(int fd) {
        auto it = fd_to_data_.find(fd);
        if (it != fd_to_data_.end()) {
            struct io_uring_sqe *sqe = io_uring_get_sqe(&ring_);
            if (!sqe) {
                throw std::runtime_error("Failed to get SQE for poll cancel");
            }
            io_uring_prep_poll_remove(sqe, (__u64)(uintptr_t)it->second);
            pending_sqes_++;
            fd_to_data_.erase(it);
        }
    }

    int wait(std::vector<Event>& ready_events, int timeout_ms) {
        if (pending_sqes_ > 0) {
            io_uring_submit(&ring_);
            pending_sqes_ = 0;
        }

        ready_events.clear();

        struct io_uring_cqe *cqe;
        struct __kernel_timespec ts;
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (timeout_ms % 1000) * 1000000;

        int ret = io_uring_wait_cqe_timeout(&ring_, &cqe, &ts);
        if (ret < 0) {
            if (ret == -ETIME) {
                return 0;
            }
            std::cerr << "io_uring_wait_cqe failed: " << strerror(-ret) << std::endl;
            throw std::runtime_error("Runtime error in event loop wait");
        }

        unsigned head;
        unsigned count = 0;
        io_uring_for_each_cqe(&ring_, head, cqe) {
            count++;

            if (cqe->res < 0) {
                continue;
            }

            void* user_data_ptr = io_uring_cqe_get_data(cqe);
            UserData *data = reinterpret_cast<UserData*>(user_data_ptr);
            if (!data) {
                continue;
            }

            switch (data->op_type) {
                case UserData::OpType::POLL: {
                    Event event;
                    event.fd = data->fd;
                    event.type = Event::EventType::Poll;
                    event.events = from_epoll(cqe->res);
                    ready_events.push_back(event);

                    auto it = fd_to_data_.find(data->fd);
                    if (it != fd_to_data_.end()) {
                        prepare_poll_event(data->fd, data->events);
                    }
                    break;
                }
                case UserData::OpType::READ: {
                    Event event;
                    event.fd = data->fd;
                    event.type = Event::EventType::Read;
                    event.buffer_id = data->buffer_id;
                    event.size = cqe->res;
                    ready_events.push_back(event);
                    break;
                }
                case UserData::OpType::WRITE: {
                    Event event;
                    event.fd = data->fd;
                    event.type = Event::EventType::Write;
                    event.buffer_id = data->buffer_id;
                    event.size = cqe->res;
                    ready_events.push_back(event);
                    break;
                }
            }

            release_user_data(data);
        }

        io_uring_cq_advance(&ring_, count);

        if (io_uring_sq_ready(&ring_) > 0) {
            io_uring_submit(&ring_);
        }

        return ready_events.size();
    }

    void prepare_poll_event(int fd, uint32_t events) {
        if (fd < 0) {
            std::cerr << "Invalid file descriptor: " << fd << std::endl;
            return;
        }
        struct io_uring_sqe *sqe = io_uring_get_sqe(&ring_);
        if (!sqe) {
            throw std::runtime_error("Failed to get SQE for poll");
        }

        UserData* data = allocate_user_data();
        data->fd = fd;
        data->events = events;
        data->op_type = UserData::OpType::POLL;
        data->buffer_id = -1;

        io_uring_prep_poll_add(sqe, fd, to_epoll(events));
        io_uring_sqe_set_data(sqe, data);
        fd_to_data_[fd] = data;
    }

    void prepare_read_event(int fd, int buffer_id) {
        if (buffer_id < 0) {
            throw std::runtime_error("buffer index is invalid for read");
        }

        struct io_uring_sqe *sqe = io_uring_get_sqe(&ring_);
        if (!sqe) {
            release_buffer(buffer_id);
            throw std::runtime_error("Failed to get SQE for read");
        }

        UserData* data = allocate_user_data();
        data->fd = fd;
        data->events = 0;
        data->op_type = UserData::OpType::READ;
        data->buffer_id = buffer_id;
        io_uring_prep_read_fixed(sqe, fd, iov_[buffer_id].iov_base, buffer_size_, -1, buffer_id);
        io_uring_sqe_set_data(sqe, data);
    }

    void prepare_write_event(int fd, int buffer_id, int size) {
        if (buffer_id < 0) {
            throw std::runtime_error("buffer index is invalid for write");
        }

        struct io_uring_sqe *sqe = io_uring_get_sqe(&ring_);
        if (!sqe) {
            release_buffer(buffer_id);
            throw std::runtime_error("Failed to get SQE for write");
        }

        UserData* data = allocate_user_data();
        data->fd = fd;
        data->events = 0;
        data->op_type = UserData::OpType::WRITE;
        data->buffer_id = buffer_id;
        io_uring_prep_write_fixed(sqe, fd, iov_[buffer_id].iov_base, size, -1, buffer_id);
        io_uring_sqe_set_data(sqe, data);
    }

    int flush() {
        if (pending_sqes_ > 0 || io_uring_sq_ready(&ring_) > 0) {
            pending_sqes_ = 0;
            return io_uring_submit(&ring_);
        }
        return 0;
    }

    // Get a free buffer ID
    int get_free_buffer() {
        if (free_buffers_.empty()) {
            return -1; // No free buffers
        }
        
        int buffer_id = free_buffers_.back();
        free_buffers_.pop_back();
        return buffer_id;
    }

    // Get a pointer to a buffer by ID
    void* get_buffer(int buffer_id) {
        if (buffer_id < 0 || buffer_id >= static_cast<int>(num_buffers_)) {
            return nullptr;
        }
        return iov_[buffer_id].iov_base;
    }

    // Release a buffer after use
    void release_buffer(int buffer_id) {
        if (buffer_id < 0 || buffer_id >= static_cast<int>(num_buffers_)) {
            return;
        }
        free_buffers_.push_back(buffer_id);
    }

private:
    io_uring ring_;
    size_t ring_size_;
    size_t buffer_size_;
    size_t num_buffers_;
    std::vector<char> buffers_;
    std::vector<struct iovec> iov_;
    std::vector<int> free_buffers_;
    std::unordered_map<int, UserData*> fd_to_data_;
    int pending_sqes_ = 0;

    std::vector<UserData> user_data_pool_;
    std::vector<int> free_user_data_;

    UserData* allocate_user_data() {
        if (free_user_data_.empty()) {
            std::cerr << "UserData pool exhausted! Pool size: " << kRingSize << std::endl;
            return nullptr;
        }
        
        int index = free_user_data_.back();
        free_user_data_.pop_back();
        return &user_data_pool_[index];
    }

    void release_user_data(UserData* data) {
        if (!data) return;
        
        // Ensure this UserData is from our pool
        if (data < user_data_pool_.data() || 
            data >= user_data_pool_.data() + user_data_pool_.size()) {
            std::cerr << "Attempting to release UserData not from pool!" << std::endl;
            return;
        }
        // Return to free list
        free_user_data_.push_back(data->pool_index);
    }
};

} // end of namespace network