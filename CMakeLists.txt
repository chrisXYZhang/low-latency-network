cmake_minimum_required(VERSION 3.16)
project(low-latency-network LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# --- Dependencies ---
find_package(OpenSSL REQUIRED)
find_package(Boost REQUIRED COMPONENTS system)

# liburing (no cmake module typically, use pkg-config)
find_package(PkgConfig REQUIRED)
pkg_check_modules(URING REQUIRED liburing)

# simdutf — try system install first, otherwise fetch from source
find_package(simdutf CONFIG QUIET)
if(NOT simdutf_FOUND)
    include(FetchContent)
    FetchContent_Declare(
        simdutf
        GIT_REPOSITORY https://github.com/simdutf/simdutf.git
        GIT_TAG        v6.4.0
        GIT_SHALLOW    TRUE
    )
    set(SIMDUTF_TESTS OFF CACHE BOOL "" FORCE)
    set(SIMDUTF_BENCHMARKS OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(simdutf)
endif()

# --- Library ---
add_library(network STATIC
    src/TCPSocket.cpp
    src/TCPClient.cpp
    src/TCPConnection.cpp
)

target_include_directories(network PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${URING_INCLUDE_DIRS}
)

target_link_libraries(network PUBLIC
    OpenSSL::SSL
    OpenSSL::Crypto
    ${URING_LIBRARIES}
    simdutf::simdutf
)

# --- Benchmark executable ---
add_executable(benchmark benchmarks/client.cpp)

target_include_directories(benchmark PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
)

target_link_libraries(benchmark PRIVATE
    network
    Boost::system
    pthread
)
