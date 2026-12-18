#!/usr/bin/env python3
"""A TCP relay that loses one reply: the broken network of
`ci/nfstest.sh verify`'s check of the reply cache (src/rpc/reply_cache.rs).

It stands between a Linux NFS client and the server and forwards
everything. When the file <dir>/arm holds a procedure's number, it
swallows the next reply to an NFSv3 call of that procedure and resets
both connections. The client then connects again, from the port it had,
and sends the call again with its xid. To the server a client is one
address and port however often it connects: the relay sends from a
reserved port of its own, which it keeps for that client.

usage: reply-relay.py <listen-port> <server-ip> <server-port> <dir>

Its log goes to stdout, one line an event: "LOST" for a reply swallowed,
"COPY" for the server's answer to the call sent again.
"""
import os
import select
import socket
import struct
import sys
import threading
import time

LISTEN, SERVER, PORT, DIR = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.argv[4]
NAMES = {2: "SETATTR", 7: "WRITE", 8: "CREATE", 9: "MKDIR", 10: "SYMLINK",
         11: "MKNOD", 12: "REMOVE", 13: "RMDIR", 14: "RENAME", 15: "LINK"}
# The relay's own ports toward the server: reserved, and below those a
# Linux client takes for itself (665 to 1023: RPC_DEF_MIN_RESVPORT and
# RPC_DEF_MAX_RESVPORT, include/linux/sunrpc/xprtsock.h, v6.12).
PORTS = iter(range(600, 665))
lock = threading.Lock()
calls, lost, kept = {}, {}, {}


def log(text):
    print(f"{time.time():.3f} {text}", flush=True)


def bound(port):
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("", port))
    return sock


def port_of(peer):
    """The port the relay sends from for the client at `peer`: the same
    for as long as the relay runs, held by a socket that is never
    connected, so that nothing else is given it between two connections."""
    with lock:
        while peer not in kept:
            port = next(PORTS)
            try:
                kept[peer] = (port, bound(port))
            except OSError:
                pass
        return kept[peer][0]


def reset(sock):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    sock.close()


def disarmed(procedure):
    """Whether <dir>/arm named `procedure`; it is removed when it did."""
    arm = os.path.join(DIR, "arm")
    with lock:
        try:
            with open(arm) as named:
                if int(named.read()) != procedure:
                    return False
            os.remove(arm)
            return True
        except (OSError, ValueError):
            return False


class Records:
    """The whole records of a byte stream (RFC 5531 section 11), each
    with the bytes it came in, its record marks among them."""

    def __init__(self):
        self.unread, self.raw, self.record = bytearray(), bytearray(), bytearray()

    def feed(self, data):
        self.unread += data
        while len(self.unread) >= 4:
            (mark,) = struct.unpack(">I", self.unread[:4])
            end = 4 + (mark & 0x7FFFFFFF)
            if len(self.unread) < end:
                break
            self.raw += self.unread[:end]
            self.record += self.unread[4:end]
            del self.unread[:end]
            if mark >> 31:
                yield bytes(self.raw), bytes(self.record)
                self.raw, self.record = bytearray(), bytearray()


def serve(client, peer, n):
    port = port_of(peer)
    server = bound(port)
    server.connect((SERVER, PORT))
    log(f"conn {n}: the client's port {peer[1]}, to the server from port {port}")
    sent, answered = Records(), Records()
    while True:
        for sock in select.select([client, server], [], [])[0]:
            data = sock.recv(1 << 16)
            if not data:
                client.close()
                server.close()
                return
            if sock is client:
                for _, call in sent.feed(data):
                    if len(call) >= 24:
                        xid, kind, _, program, _, procedure = struct.unpack(">6I", call[:24])
                        if kind == 0 and program == 100003:
                            with lock:
                                calls[xid] = procedure
                server.sendall(data)
                continue
            for raw, reply in answered.feed(data):
                if len(reply) < 28:
                    client.sendall(raw)
                    continue
                xid, status = struct.unpack(">I", reply[:4])[0], struct.unpack(">I", reply[24:28])[0]
                with lock:
                    procedure, first = calls.pop(xid, None), lost.pop(xid, None)
                said = f"{NAMES.get(procedure, procedure)} xid={xid:#010x} status={status} conn {n}"
                if first is not None:
                    log(f"COPY {said} (the original: status={first})")
                elif procedure is not None and disarmed(procedure):
                    with lock:
                        lost[xid] = status
                    log(f"LOST {said}: both connections reset")
                    reset(client)
                    reset(server)
                    return
                client.sendall(raw)


def served(client, peer, n):
    try:
        serve(client, peer, n)
    except (OSError, StopIteration) as error:
        log(f"conn {n}: ended, {error!r}")
        client.close()


def main():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("", LISTEN))
    listener.listen()
    log(f"relay: port {LISTEN} to {SERVER}:{PORT}")
    n = 0
    while True:
        client, peer = listener.accept()
        n += 1
        threading.Thread(target=served, args=(client, peer, n), daemon=True).start()


main()
