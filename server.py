#!/usr/bin/env python3
# Python 3.7+, без pip. Раздаёт cam.html/vr.html и пересылает координаты.
import asyncio, base64, datetime, hashlib, os, secrets, socket, ssl, struct

PORT = 8443
DIR = os.path.dirname(os.path.abspath(__file__))
CERT, KEY = os.path.join(DIR, "cert.pem"), os.path.join(DIR, "key.pem")
PAGES = {"/": "vr.html", "/vr.html": "vr.html", "/cam.html": "cam.html", "/solo.html": "solo.html"}
viewers = set()

def frame(data, op=1):
    n = len(data)
    head = bytes([0x80 | op, n]) if n < 126 else bytes([0x80 | op, 126]) + struct.pack(">H", n)
    return head + data

async def websocket(reader, writer, key, role):
    accept = base64.b64encode(hashlib.sha1(
        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    writer.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                  "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n" % accept).encode())
    if role == "vr":
        viewers.add(writer)
    print("Подключён:", role)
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
            elif op == 1 and role == "cam":
                out = frame(data)
                for v in list(viewers):
                    # медленному клиенту старые кадры не копим
                    if v.transport.get_write_buffer_size() < 4096:
                        v.write(out)
    finally:
        viewers.discard(writer)
        print("Отключён:", role)

async def handle(reader, writer):
    try:
        lines = (await reader.readuntil(b"\r\n\r\n")).decode("latin1").split("\r\n")
        path, _, query = lines[0].split(" ")[1].partition("?")
        headers = {k.lower(): v.strip() for k, _, v in (l.partition(":") for l in lines[1:])}
        if path == "/ws" and "sec-websocket-key" in headers:
            await websocket(reader, writer, headers["sec-websocket-key"],
                            "cam" if "role=cam" in query else "vr")
        else:
            name, status, body = PAGES.get(path), "200 OK", b"Not found"
            if name:
                with open(os.path.join(DIR, name), "rb") as f:
                    body = f.read()
            else:
                status = "404 Not Found"
            writer.write(("HTTP/1.1 %s\r\nContent-Type: text/html; charset=utf-8\r\n"
                          "Content-Length: %d\r\nCache-Control: no-store\r\n"
                          "Connection: close\r\n\r\n" % (status, len(body))).encode() + body)
            await writer.drain()
    except Exception:
        pass  # оборванные соединения и отказ от сертификата
    finally:
        writer.close()

def der(tag, *parts):
    body = b"".join(parts)
    n = len(body)
    size = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    head = bytes([n]) if n < 128 else bytes([128 | len(size)]) + size
    return bytes([tag]) + head + body

def num(x):
    return der(2, x.to_bytes(x.bit_length() // 8 + 1, "big"))

def is_prime(n):
    if any(n % p == 0 for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)):
        return False
    d, r = n - 1, 0
    while not d & 1:
        d, r = d >> 1, r + 1
    for _ in range(20):
        x = pow(2 + secrets.randbelow(n - 3), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True

def prime():
    while True:
        p = secrets.randbits(1024) | (3 << 1022) | 1
        if p % 65537 != 1 and is_prime(p):
            return p

def inverse(a, m):
    x, y, g, h = 1, 0, a, m
    while h:
        q = g // h
        g, h, x, y = h, g - q * h, y, x - q * y
    return x % m

def pem(name, data):
    b = base64.encodebytes(data).decode()
    return "-----BEGIN %s-----\n%s-----END %s-----\n" % (name, b, name)

def make_cert(ips):
    print("Создаю сертификат, подождите до минуты...")
    p, q = prime(), prime()
    n, e = p * q, 65537
    d = inverse(e, (p - 1) * (q - 1))
    key = der(0x30, *map(num, (0, n, e, d, p, q, d % (p - 1), d % (q - 1), inverse(q, p))))
    oid = lambda h: der(6, bytes.fromhex(h))
    alg = der(0x30, oid("2a864886f70d01010b"), der(5))
    name = der(0x30, der(0x31, der(0x30, oid("550403"), der(12, b"vr.local"))))
    now = datetime.datetime.now(datetime.timezone.utc)
    day = lambda k: der(0x17, (now + datetime.timedelta(k)).strftime("%y%m%d%H%M%SZ").encode())
    pub = der(0x30, der(0x30, oid("2a864886f70d010101"), der(5)),
              der(3, b"\0", der(0x30, num(n), num(e))))
    san = der(0x30, *[der(0x87, socket.inet_aton(i)) for i in ips])
    ext = der(0xA3, der(0x30, der(0x30, oid("551d11"), der(4, san))))
    tbs = der(0x30, der(0xA0, num(2)), num(secrets.randbits(63)), alg, name,
              der(0x30, day(-1), day(365)), name, pub, ext)
    info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(tbs).digest()
    block = b"\0\1" + b"\xff" * (253 - len(info)) + b"\0" + info
    sig = pow(int.from_bytes(block, "big"), d, n).to_bytes(256, "big")
    with open(KEY, "w") as f:
        f.write(pem("RSA PRIVATE KEY", key))
    with open(CERT, "w") as f:
        f.write(pem("CERTIFICATE", der(0x30, tbs, alg, der(3, b"\0", sig))))

def local_ips():
    try:
        found = socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        found = []
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        found.insert(0, s.getsockname()[0])
    except OSError:
        pass
    finally:
        s.close()
    return [i for i in dict.fromkeys(found) if not i.startswith("127.")]

def main():
    ips = local_ips()
    if not (os.path.exists(CERT) and os.path.exists(KEY)):
        make_cert(ips)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.run_until_complete(asyncio.start_server(handle, "0.0.0.0", PORT, ssl=ctx))
    if not ips:
        print("Сеть не найдена: подключите компьютер к Wi-Fi или роутеру")
    for ip in ips:
        print("\nКамера: https://%s:%d/cam.html" % (ip, PORT))
        print("VR:     https://%s:%d/vr.html" % (ip, PORT))
        print("Один телефон: https://%s:%d/solo.html" % (ip, PORT))
    try:
        loop.run_forever()
    except KeyboardInterrupt:
        pass

main()
