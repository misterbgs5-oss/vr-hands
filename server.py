#!/usr/bin/env python3
import asyncio, base64, hashlib, json, os, socket, struct

PORT = int(os.environ.get("PORT", 10000))
DIR = os.path.dirname(os.path.abspath(__file__))
PAGES = {
    "/": "vr.html",
    "/vr.html": "vr.html",
    "/cam.html": "cam.html",
    "/pad.html": "pad.html",
    "/solo.html": "solo.html",
    "/pc.html": "pc.html",
}

clients = {"cam": set(), "pad": set(), "vr": set(), "pc": set()}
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
    if n < 126:
        head = bytes([0x80 | op, n])
    elif n < 65536:
        head = bytes([0x80 | op, 126]) + struct.pack(">H", n)
    else:
        head = bytes([0x80 | op, 127]) + struct.pack(">Q", n)
    return head + data

def send_raw(writer, payload_bytes, max_buf=16384):
    try:
        if writer.transport.get_write_buffer_size() < max_buf:
            writer.write(payload_bytes)
            return True
    except Exception:
        return False
    return True

def broadcast_status():
    msg = json.dumps({
        "status": {
            "cam": len(clients["cam"]),
            "pad": len(clients["pad"]),
            "vr": len(clients["vr"]),
            "pc": len(clients["pc"]),
        }
    }).encode("utf-8")
    out = frame(msg)
    for group in ("pc", "cam", "pad", "vr"):
        for w in list(clients[group]):
            if not send_raw(w, out, max_buf=16384):
                clients[group].discard(w)

async def websocket(reader, writer, key, role):
    global last_cfg
    if role not in clients:
        role = "vr"
    set_nodelay(writer)
    accept = base64.b64encode(hashlib.sha1(
        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    writer.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                  "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n" % accept).encode())
    await writer.drain()
    clients[role].add(writer)
    if last_cfg:
        send_raw(writer, frame(last_cfg), max_buf=16384)
    print("Подключён:", role, flush=True)
    broadcast_status()

    try:
        while True:
            a, b = await reader.readexactly(2)
            op, n = a & 15, b & 127
            if n == 126:
                n = struct.unpack(">H", await reader.readexactly(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", await reader.readexactly(8))[0]
                if n > 200000:
                    break
            mask = await reader.readexactly(4) if b & 128 else b"\0\0\0\0"
            data = bytes(c ^ mask[i & 3] for i, c in enumerate(await reader.readexactly(n)))
            if op == 8:
                break
            if op == 9:
                writer.write(frame(data, 10))
                await writer.drain()
                continue
            if op != 1:
                continue

            out = frame(data)

            # Команды и настройки всегда доходят до всех нужных устройств
            if b'"cfg"' in data:
                last_cfg = data
                for group in ("vr", "cam", "pc", "pad"):
                    for w in list(clients[group]):
                        if w is not writer:
                            send_raw(w, out, max_buf=16384)
                continue

            if b'"cmd"' in data:
                for group in ("vr", "cam", "pc", "pad"):
                    for w in list(clients[group]):
                        if w is not writer:
                            send_raw(w, out, max_buf=16384)
                continue

            if role == "cam":
                if b'"preview"' in data:
                    for w in list(clients["pc"]):
                        send_raw(w, out, max_buf=32768)
                else:
                    for w in list(clients["vr"]):
                        send_raw(w, out, max_buf=2048)
                    for w in list(clients["pc"]):
                        send_raw(w, out, max_buf=8192)

            elif role == "pad":
                for w in list(clients["vr"]):
                    send_raw(w, out, max_buf=2048)
                for w in list(clients["pc"]):
                    send_raw(w, out, max_buf=8192)

            elif role == "vr":
                for w in list(clients["pc"]):
                    send_raw(w, out, max_buf=8192)
    finally:
        clients[role].discard(writer)
        print("Отключён:", role, flush=True)
        broadcast_status()

async def handle(reader, writer):
    try:
        lines = (await reader.readuntil(b"\r\n\r\n")).decode("latin1").split("\r\n")
        parts = lines[0].split(" ")
        method = parts[0]
        path, _, query = parts[1].partition("?")
        headers = {k.lower(): v.strip() for k, _, v in (l.partition(":") for l in lines[1:])}
        if path == "/ws" and "sec-websocket-key" in headers:
            if "role=cam" in query:
                role = "cam"
            elif "role=pad" in query:
                role = "pad"
            elif "role=pc" in query:
                role = "pc"
            else:
                role = "vr"
            await websocket(reader, writer, headers["sec-websocket-key"], role)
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
    print(f"Сервер запущен на 0.0.0.0:{PORT} (HTTP, TCP_NODELAY, Pad+VR+PC)", flush=True)
    async with server:
        await server.serve_forever()

if __name__ == "__main__":
    asyncio.run(main())
