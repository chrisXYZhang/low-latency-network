#include <boost/asio/connect.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/websocket.hpp>
#include <boost/beast/websocket/ssl.hpp>
#include <chrono>
#include <iostream>
#include <pthread.h>
#include <sched.h>
#include <set>
#include <thread>

#include "EpollPolicy.h"
#include "IOuringPolicy.h"
#include "EventLoop.h"
#include "TCPConnection.h"
#include "TCPReconnectable.h"


void pin_thread_to_core(std::thread& t, int core_id) {
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(core_id, &cpuset);
    int rc = pthread_setaffinity_np(t.native_handle(), sizeof(cpu_set_t), &cpuset);
    if (rc != 0) {
        std::cerr << "Failed to pin thread to core " << core_id << ": "
            << std::strerror(rc) << "\n";
    }
}

using namespace std;
using namespace std::chrono;
namespace net = boost::asio;
namespace websocket = boost::beast::websocket;

struct Stats {
    std::vector<int64_t> latencies_ns;

    void record(int64_t latency_ns) { latencies_ns.push_back(latency_ns); }

    void print(const std::string& label) {
        if (latencies_ns.empty()) {
            std::cout << label << ": No samples\n";
            return;
        }

        std::sort(latencies_ns.begin(), latencies_ns.end());
        size_t n = latencies_ns.size();
        int64_t q1 = latencies_ns[n / 4];
        int64_t median = latencies_ns[n / 2];
        int64_t q3 = latencies_ns[3 * n / 4];

        double sum = 0;
        for (int64_t x : latencies_ns)
            sum += x;
        double mean = sum / n;

        double sq_sum = 0;
        for (int64_t x : latencies_ns)
            sq_sum += (x - mean) * (x - mean);
        double var = sq_sum / n;

        std::cout << label << " latency stats (ns):\n";
        std::cout << "Samples: " << n << "\n";
        std::cout << "Q1: " << q1 << "\n";
        std::cout << "Median: " << median << "\n";
        std::cout << "Q3: " << q3 << "\n";
        std::cout << "Mean: " << mean << "\n";
        std::cout << "Variance: " << var << "\n\n";
    }
};

void run_epoll_client(Stats& stats) {
    network::EventLoop<network::EpollPolicy> loop;
    std::thread loop_thread([&]() { loop.run(); });

    std::string ca_path = "/etc/ssl/certs/ca-certificates.crt";
    network::TCPConnection conn("127.0.0.1", 9000, false, "/", loop, ca_path);

    conn.set_on_connect([&](bool success) {
        if (success)
            std::cout << "[custom] connected\n";
        });

    conn.set_on_message([&](const char* data, size_t len, bool) {
        int64_t sent_ts = std::stoll(std::string(data, len));
        int64_t now_ts =
            duration_cast<nanoseconds>(system_clock::now().time_since_epoch())
            .count();
        stats.record(now_ts - sent_ts);
        });

    conn.set_on_close([] { std::cout << "[custom] closed\n"; });

    conn.start();
    std::this_thread::sleep_for(std::chrono::seconds(10));
    loop.stop();
    loop_thread.join();
}

void run_io_ring_client(Stats& stats) {
    network::EventLoop<network::IOuringPolicy> loop;
    std::thread loop_thread([&]() { loop.run(); });

    std::string ca_path = "/etc/ssl/certs/ca-certificates.crt";
    network::TCPConnection conn("127.0.0.1", 9000, false, "/", loop, ca_path);

    conn.set_on_connect([&](bool success) {
        if (success)
            std::cout << "[custom] connected\n";
        });

    conn.set_on_message([&](const char* data, size_t len, bool) {
        int64_t sent_ts = std::stoll(std::string(data, len));
        int64_t now_ts =
            duration_cast<nanoseconds>(system_clock::now().time_since_epoch())
            .count();
        stats.record(now_ts - sent_ts);
        });

    conn.set_on_close([] { std::cout << "[custom] closed\n"; });
    /*
    conn.set_on_error([&] (int err) { 
        std::cout << "[custom] errored\n"; 
    });
    */

    conn.start();
    std::this_thread::sleep_for(std::chrono::seconds(10));
    loop.stop();
    loop_thread.join();
}

void run_boost_client(Stats& stats) {
    net::io_context ioc;
    net::ip::tcp::resolver resolver(ioc);
    websocket::stream<net::ip::tcp::socket> ws(ioc);

    auto const results = resolver.resolve("127.0.0.1", "9000");
    net::connect(ws.next_layer(), results.begin(), results.end());

    int fd = ws.next_layer().native_handle();

    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS, &one, sizeof(one));
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &one, sizeof(one));

    ws.handshake("127.0.0.1", "/");
    std::cout << "[boost] connected\n";

    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);

    while (std::chrono::steady_clock::now() < deadline) {
        boost::beast::flat_buffer buffer;
        ws.read(buffer);
        auto s = boost::beast::buffers_to_string(buffer.data());
        int64_t sent_ts = std::stoll(s);
        int64_t now_ts =
            duration_cast<nanoseconds>(system_clock::now().time_since_epoch())
            .count();
        stats.record(now_ts - sent_ts);
    }

    ws.close(websocket::close_code::normal);
}

void benchmark() {
    Stats custom_stats;
    Stats boost_stats;

    std::thread t1(run_io_ring_client, std::ref(custom_stats));
    //std::thread t2(run_epoll_client, std::ref(custom_stats));
    std::thread t2(run_boost_client, std::ref(boost_stats));

    pin_thread_to_core(t1, 2);
    pin_thread_to_core(t2, 3);

    t1.join();
    t2.join();

    custom_stats.print("Custom client");
    boost_stats.print("Boost client");
}

int main() {
    benchmark();
    return 0;
}