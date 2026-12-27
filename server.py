#!/usr/bin/env python3
import asyncio, base64, hashlib, json, os, socket, struct

PORT = int(os.environ.get("PORT", 10000))
DIR = os.path.dirname(os.path.abspath(__file__))
PAGES = {"/": "vr.html", "/vr.html": "vr.html", "/cam.html": "cam.html", "/solo.html": "solo.html"}
viewers = set()
last_cfg = None

def set_nodelay(writer):
    sock = writer.get_extra_info("socket")
    if sock:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

def frame(data, op=1):
    n = len(data)
    head = bytes([0x80 | op, n]) if n < 126 else bytes([0x80 | op, 126]) + struct.pack(">H", n)
    return head + data

async def websocket(reader, writer, key, role):
    global last_cfg
    set_nodelay(writer)
    accept = base64.b64encode(hashlib.sha1(
        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    writer.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                  "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n" % accept).encode())
    await writer.drain()
    if role == "vr":
        viewers.add(writer)
        if last_cfg:
            writer.write(frame(last_cfg))
    print("Подключён:", role, flush=True)
    try:
        while True:
            a, b = await reader.readexactly(2)
            op, n = a & 15, b & 127
            if n == 126:
                n = struct.unpack(">H", await reader.readexactly(2))[0]
            elif n == 127:
                break
            mask = await reader.readexactly(4) if b & 128 else b"\0\0\0\0"
            data = bytes(c ^ mask[i & 3] for i, c in enumerate(await reader.readexactly(n)))
            if op == 8:
                break
            if op == 9:
                writer.write(frame(data, 10))
                await writer.drain()
            elif op == 1 and role == "cam":
                if b'"cfg"' in data:
                    try:
                        parsed = json.loads(data.decode("utf-8"))
                        if "cfg" in parsed and len(parsed) == 1:
                            last_cfg = data
                    except Exception:
                        pass
                out = frame(data)
                dead = []
                for v in list(viewers):
                    try:
                        if v.transport.get_write_buffer_size() < 2048:
                            v.write(out)
                    except Exception:
                        dead.append(v)
                for v in dead:
                    viewers.discard(v)
    finally:
        viewers.discard(writer)
        print("Отключён:", role, flush=True)

async def handle(reader, writer):
    try:
        lines = (await reader.readuntil(b"\r\n\r\n")).decode("latin1").split("\r\n")
        parts = lines[0].split(" ")
        method = parts[0]
        path, _, query = parts[1].partition("?")
        headers = {k.lower(): v.strip() for k, _, v in (l.partition(":") for l in lines[1:])}
        if path == "/ws" and "sec-websocket-key" in headers:
            await websocket(reader, writer, headers["sec-websocket-key"],
                            "cam" if "role=cam" in query else "vr")
        else:
            name, status, body = PAGES.get(path), "200 OK", b"Not found"
            if name and os.path.exists(os.path.join(DIR, name)):
                with open(os.path.join(DIR, name), "rb") as f:
                    body = f.read()
            else:
                status = "404 Not Found"
            head = ("HTTP/1.1 %s\r\nContent-Type: text/html; charset=utf-8\r\n"
                    "Content-Length: %d\r\nCache-Control: no-store\r\n"
                    "Connection: close\r\n\r\n" % (status, len(body))).encode()
            writer.write(head if method == "HEAD" else head + body)
            await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()

async def main():
    server = await asyncio.start_server(handle, "0.0.0.0", PORT)
    print(f"Сервер запущен на 0.0.0.0:{PORT} (HTTP, TCP_NODELAY)", flush=True)
    async with server:
        await server.serve_forever()

if __name__ == "__main__":
    asyncio.run(main())
