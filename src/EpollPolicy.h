#pragma once

#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <sys/epoll.h>
#include <unistd.h>
#include <vector>

#include "IOPolicy.h"

namespace network {

class EpollPolicy {
public:

    explicit EpollPolicy() 
    {
        epoll_fd_ = ::epoll_create1(EPOLL_CLOEXEC);
        if (epoll_fd_ == -1)
            throw std::runtime_error("Failed to create epoll instance: " +
                std::string(std::strerror(errno)));
        epoll_events_.resize(kMaxEvents);
    }

    ~EpollPolicy() {
        if (epoll_fd_ != -1) {
            ::close(epoll_fd_);
            epoll_fd_ = -1;
        }
    }

    EpollPolicy(EpollPolicy&& other) noexcept
        : epoll_fd_(other.epoll_fd_), epoll_events_(std::move(other.epoll_events_)) 
    {
        other.epoll_fd_ = -1;
    }

    EpollPolicy& operator=(EpollPolicy&& other) noexcept 
    {
        if (this != &other) {
            if (epoll_fd_ != -1)
                ::close(epoll_fd_);
            epoll_fd_ = other.epoll_fd_;
            epoll_events_ = std::move(other.epoll_events_);
            other.epoll_fd_ = -1;
        }
        return *this;
    }

    void add(int fd, uint32_t events) 
    {
        epoll_event ev = {};
        ev.events = to_epoll(events) | EPOLLET;
        ev.data.fd = fd;
        if (::epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &ev) == -1) {
            throw std::runtime_error("Failed to add fd to epoll: " +
                std::string(std::strerror(errno)));
        }
    }

    void modify(int fd, uint32_t events) 
    {
        epoll_event ev = {};
        ev.events = to_epoll(events) | EPOLLET;
        ev.data.fd = fd;
        if (::epoll_ctl(epoll_fd_, EPOLL_CTL_MOD, fd, &ev) == -1) {
            throw std::runtime_error("Failed to modify fd in epoll: " +
                std::string(std::strerror(errno)));
        }
    }

    void remove(int fd) 
    {
        if (::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, fd, nullptr) == -1 &&
            errno != ENOENT) {
            std::cerr << "Failed to remove fd from epoll: " << std::strerror(errno)
                << std::endl;
        }
    }

    int wait(std::vector<Event>& ready_events, int timeout_ms) 
    {
        int nfds = ::epoll_wait(epoll_fd_, epoll_events_.data(),
            epoll_events_.size(), timeout_ms);

        if (nfds < 0)
            return -1;

        ready_events.clear();
        for (int i = 0; i < nfds; ++i) {
            ready_events.push_back(
                Event{ .fd = epoll_events_[i].data.fd,
                      .events = from_epoll(epoll_events_[i].events) });
        }
        return nfds;
    }

private:
    int epoll_fd_ = -1;
    std::vector<epoll_event> epoll_events_;

    
};

} // end of namespace network