#!/usr/bin/env python3
import socket
import struct
import sys

ANSWERS = {
    "meta.vaulte.test": "169.254.169.254",
    "loop.vaulte.test": "127.0.0.1",
    "priv.vaulte.test": "10.1.2.3",
    "gw.vaulte.test": "172.17.0.1",
    "public.vaulte.test": "1.1.1.1",
    "example.com": "1.1.1.1",
}


def read_name(packet, offset):
    labels = []
    while True:
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        labels.append(packet[offset : offset + length].decode())
        offset += length
    return ".".join(labels).lower(), offset


def encode_name(name):
    out = b""
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def main():
    log_path = sys.argv[1] if len(sys.argv) > 1 else "/queries.log"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 53))
    while True:
        data, addr = sock.recvfrom(512)
        if len(data) < 12:
            continue
        name, offset = read_name(data, 12)
        qtype, qclass = struct.unpack("!HH", data[offset : offset + 4])
        with open(log_path, "a", encoding="utf-8") as handle:
            handle.write(name + "\n")
            handle.flush()
        ip = ANSWERS.get(name)
        flags = 0x8180 if ip and qtype == 1 else 0x8183
        reply = data[:2] + struct.pack("!HHHHH", flags, 1, 1 if ip and qtype == 1 else 0, 0, 0)
        reply += encode_name(name) + struct.pack("!HH", qtype, qclass)
        if ip and qtype == 1:
            reply += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(ip)
        sock.sendto(reply, addr)


if __name__ == "__main__":
    main()
