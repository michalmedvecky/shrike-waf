"""One network probe for the attack lab's containment-check (README.md).

Run inside a container with `docker exec -i CID python3 - KIND ARGS < probe.py`
(both the tools and the ZAP image have python3), or on the host.

    tcp HOST PORT    a TCP connection (IPv4 or IPv6 literal)
    dns SERVER [NAME]  a raw UDP DNS query for NAME (example.com) to SERVER:53;
                     any answer counts, an error answer included
    icmp HOST        an ICMP echo (raw socket, else an unprivileged ping socket)

Exit 0: the destination answered. 1: no answer (blocked). 2: the probe could
not be run at all (for example no permission for any ICMP socket), which
proves nothing either way.
"""
import socket
import struct
import sys
import time

TIMEOUT = 5


def tcp(host, port):
    try:
        socket.create_connection((host, int(port)), TIMEOUT).close()
        return 0
    except OSError:
        return 1


def dns(server, name="example.com"):
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    q = b"\x53\x48\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(TIMEOUT)
    try:
        s.sendto(q, (server, 53))
        return 0 if s.recv(512)[:2] == q[:2] else 1
    except OSError:
        return 1


def _checksum(b):
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def icmp(host):
    payload = b"shrike-probe"
    head = struct.pack("!BBHHH", 8, 0, 0, 0x5348, 1)
    pkt = struct.pack("!BBHHH", 8, 0, _checksum(head + payload), 0x5348, 1) + payload
    for kind in (socket.SOCK_RAW, socket.SOCK_DGRAM):
        try:
            s = socket.socket(socket.AF_INET, kind, socket.IPPROTO_ICMP)
            break
        except OSError:
            continue
    else:
        return 2
    s.settimeout(1)
    end = time.monotonic() + TIMEOUT
    try:
        s.sendto(pkt, (host, 0))
    except OSError:
        return 1
    while time.monotonic() < end:
        try:
            data, addr = s.recvfrom(1024)
        except socket.timeout:
            continue
        except OSError:
            return 1
        if addr[0] != host:
            continue
        if kind == socket.SOCK_RAW:
            data = data[(data[0] & 0x0F) * 4:]
        if data[:1] == b"\x00":  # echo reply
            return 0
    return 1


if __name__ == "__main__":
    kind, *args = sys.argv[1:]
    sys.exit({"tcp": tcp, "dns": dns, "icmp": icmp}[kind](*args))
