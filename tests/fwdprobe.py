"""Both ends of forwarded connections for tests/compare-forward.sh.

serve ADDR TAG [greet]  listens on a TCP address or Unix socket (a part
                        with a slash), prints where, and for each connection
                        writes TAG and echoes what it reads, or with greet
                        writes TAG and closes.
send ADDR SIZE          connects, writes SIZE bytes of a fixed pattern while
                        reading, ends its output and reads to the end. It
                        prints how many bytes came back, what they began
                        with and whether they end with what it wrote.
hold ADDR SECONDS       connects, writes a byte, waits and closes.
"""

import socket
import sys
import threading
import time


def address(a):
    if "/" in a:
        return socket.AF_UNIX, a
    host, port = a.rsplit(":", 1)
    host = host.strip("[]")
    return (socket.AF_INET6 if ":" in host else socket.AF_INET), (host, int(port))


def connect(a):
    family, where = address(a)
    c = socket.socket(family)
    c.settimeout(10)
    c.connect(where)
    return c


def serve(a, tag, greet):
    family, where = address(a)
    s = socket.socket(family)
    if family != socket.AF_UNIX:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(where)
    s.listen(64)
    name = s.getsockname()
    print(name if isinstance(name, str) else "%s:%d" % name[:2], flush=True)

    def handle(c):
        with c:
            try:
                c.sendall(tag)
                if greet:
                    return
                while True:
                    b = c.recv(65536)
                    if not b:
                        return
                    c.sendall(b)
            except OSError:
                pass

    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


def send(a, size):
    data = bytes((i * 7 + i // 251) % 256 for i in range(size))
    try:
        c = connect(a)
    except (OSError, ValueError) as e:
        print("connect failed:", type(e).__name__)
        return

    def write():
        try:
            c.sendall(data)
            c.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    w = threading.Thread(target=write)
    w.start()
    # A connection the far end gave up on may end in a reset or not, by
    # timing, so only what arrived counts.
    got = bytearray()
    try:
        while True:
            b = c.recv(65536)
            if not b:
                break
            got += b
    except OSError:
        pass
    w.join()
    c.close()
    head = bytes(got[:12])
    print("sent %d got %d head %r ends-with-sent %s" % (size, len(got), head, bool(size) and got.endswith(data)))


def hold(a, seconds):
    c = connect(a)
    c.sendall(b"h")
    time.sleep(seconds)
    c.close()


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "serve":
        serve(sys.argv[2], sys.argv[3].encode(), len(sys.argv) > 4 and sys.argv[4] == "greet")
    elif mode == "send":
        send(sys.argv[2], int(sys.argv[3]))
    elif mode == "hold":
        hold(sys.argv[2], float(sys.argv[3]))
