# Customized WebSocket Client: IO_uring + kTLS

## A Packet's Journey

1. **DNS Resolution**: Converts a domain name into an IP address
2. **Socket Creation**: A non-blocking TCP socket is created
3. **TCP Handshake**: The client initiates a three-way handshake by calling `connect()`. All TCP handshake operations occur inside the kernel
4. **TLS Handshake**: The TLS state machine and cryptographic operations are implemented in user space (e.g., OpenSSL)
5. **WebSocket Upgrade**: The client sends an HTTP/1.1 request to upgrade the connection to a WebSocket session
6. **Receiving Trade Messages**: The full data path for a single message:
   - **6a.** Exchange serializes a trade as JSON
   - **6b.** Data is framed into a WebSocket text frame, encrypted via TLS, and written to the server's socket send buffer
   - **6c.** The packet traverses the network
   - **6d.** The client NIC receives the packet and performs DMA into a kernel ring buffer
   - **6e.** The kernel TCP stack:
     - Reassembles the byte stream from incoming segments
     - Verifies sequence numbers and checksums
     - Writes the result into the socket's receive buffer (exposed to user space via `recv()`)
   - **6f.** TLS decryption: User space calls `recv()` to read encrypted bytes from the socket into OpenSSL, which performs decryption and returns plaintext data
   - **6g.** The WebSocket library:
     - Parses frame headers
     - Extracts the UTF-8 encoded payload
     - Assembles frames into a complete message
     - Passes it to the user's handler
   - **6h.** The payload is decoded from UTF-8 and parsed as JSON, producing a C++ struct containing the trade data

## Memory Operations: Standard vs Optimized

### Standard Implementation (1 DMA + 5 Copies)

1. **DMA**: NIC zero-copy DMA the received packet to kernel ring buffer
2. **Copy 1**: Kernel copies data to socket receive buffer
3. **Copy 2**: User process calls `recv()` → copies encrypted bytes to OpenSSL's input buffer
4. **Copy 3**: OpenSSL decrypts into a plaintext buffer
5. **Copy 4**: WebSocket library parses plaintext into a frame buffer
6. **Copy 5**: User handler copies and deserializes frame buffer into application memory

### Customized Implementation (0 system call and 1 DMA + 2 Copy)

1. **DMA**: NIC zero-copy DMA the received packet to kernel ring buffer
2. **Copy 1**: Kernel copies data to socket receive buffer
2. **Copy 2**: when user process calls `recv()`, Kernel intercepts and copies kTLS decrypted data into an io_uring fixed buffer
3. **Zero-copy**: Customized WebSocket client parses the frame in place
4. **Zero-copy**: Client passes payload through user handler by returning a pointer to buffer in callback

## Benchmark Results

### Boost Beast WebSocket Client
| Metric | Value (ns) |
|--------|------------|
| Samples | 952 |
| Q1 | 381,371 |
| Median | 471,910 |
| Q3 | 540,766 |
| Mean | 465,982 |
| Variance | 2.85×10¹⁰ |

### Customized Client (io_uring + batched SQE submission)
| Metric | Value (ns) |
|--------|------------|
| Samples | 950 |
| Q1 | 269,677 |
| Median | 356,365 |
| Q3 | 474,967 |
| Mean | 376,329 |
| Variance | 1.84×10¹⁰ |

### Performance Improvement
- **Median Latency Reduction**: ~24% improvement (471,910ns → 356,365ns)
- **Mean Latency Reduction**: ~19% improvement (465,982ns → 376,329ns)
- **Variance Reduction**: ~36% improvement (2.85×10¹⁰ → 1.84×10¹⁰)

## Todo:

1. UDP customized client
2. Eventloop's event queue has a mutex which should be replaced
