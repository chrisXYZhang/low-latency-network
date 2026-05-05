import asyncio
import websockets
import time

HOST = '127.0.0.1'
PORT = 9000

# Message rate control (0 = as fast as possible)
SEND_INTERVAL_SEC = 0.01

async def serve_client(websocket):
    print(f"[+] Connected: {websocket.remote_address}")
    try:
        while True:
            now = time.time()
            ts_ns = int(now * 1e9)
            msg = f"{ts_ns}"  # No newline needed, as WS frames are delimited
            await websocket.send(msg)  # Send as text frame
            if SEND_INTERVAL_SEC > 0:
                await asyncio.sleep(SEND_INTERVAL_SEC)
    except websockets.exceptions.ConnectionClosed as e:
        print(f"[-] Disconnected: {websocket.remote_address}")
        print(f"    Close code: {e.code}")
        print(f"    Reason: {e.reason}")
    except Exception as e:
        print(f"Error: {e}")

async def main():
    print(f"[*] Starting WebSocket server on ws://{HOST}:{PORT}")
    async with websockets.serve(serve_client, HOST, PORT):
        await asyncio.Future()  # Run forever

if __name__ == "__main__":
    asyncio.run(main())