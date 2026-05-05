#pragma once

#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <sys/epoll.h>
#include <unistd.h>
#include <vector>

namespace network {

constexpr size_t kMaxEvents = 1024;

struct Event {
    

    enum class PollEventType : uint32_t {
        Readable = 1,
        Writable = 2,
        Error = 4,
        Hangup = 8
    };

    enum class EventType : uint32_t {
        Poll = 0,
        Read,
        Write
    };

    int fd = -1;
    uint32_t events = 0; // for epoll event mask
    EventType type;
    int buffer_id = 0; // for fixed buffer id in read
    int size = 0; // for fixed buffer size in read
};

inline uint32_t to_epoll(uint32_t events) {
    uint32_t e = 0;
    if (events & 0x1)
        e |= EPOLLIN; // READABLE
    if (events & 0x2)
        e |= EPOLLOUT; // WRITABLE
    if (events & 0x4)
        e |= EPOLLERR; // ERROR
    if (events & 0x8)
        e |= EPOLLHUP | EPOLLRDHUP; // HANG UP
    return e;
}

inline uint32_t from_epoll(uint32_t epoll_events) {
    uint32_t e = 0;
    if (epoll_events & EPOLLIN)
        e |= 0x1; // READABLE
    if (epoll_events & EPOLLOUT)
        e |= 0x2; // WRITABLE
    if (epoll_events & EPOLLERR)
        e |= 0x4; // ERROR
    if (epoll_events & (EPOLLHUP | EPOLLRDHUP))
        e |= 0x8; // HANG UP
    return e;
}

template <typename T>
concept IOPolicyConcept = requires(T io, int fd, uint32_t events, std::vector<Event>& evs, int timeout) {
    { io.add(fd, events) } -> std::same_as<void>;
    { io.modify(fd, events) } -> std::same_as<void>;
    { io.remove(fd) } -> std::same_as<void>;
    { io.wait(evs, timeout) } -> std::same_as<int>;
};

} // end of namespace network