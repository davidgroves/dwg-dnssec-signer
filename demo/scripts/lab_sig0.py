#!/usr/bin/env python3
"""SIG(0) AXFR / UPDATE client for the compose lab tools container.

BIND dig/nsupdate speak TSIG, not SIG(0). This helper signs RFC 2931
requests with the lab KEY pair under /keys/sig0/.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import os
import socket
import struct
import sys
import time
from typing import Iterable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

T_A = 1
T_SOA = 6
T_AXFR = 252
T_SIG = 24
T_TSIG = 250
CLASS_IN = 1
CLASS_ANY = 255
OPCODE_QUERY = 0
OPCODE_UPDATE = 5
RCODE_NOERROR = 0

RCODE_NAME = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
    9: "NOTAUTH",
}


def encode_name(name: str) -> bytes:
    if name in (".", ""):
        return b"\x00"
    out = b""
    for lab in name.strip(".").split("."):
        b = lab.encode("ascii")
        if not 1 <= len(b) <= 63:
            raise ValueError(f"bad label in {name!r}")
        out += bytes([len(b)]) + b
    return out + b"\x00"


def decode_name(msg: bytes, off: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    start = off
    seen = 0
    while True:
        if off >= len(msg):
            raise ValueError("name truncated")
        llen = msg[off]
        if llen == 0:
            off += 1
            break
        if llen & 0xC0 == 0xC0:
            ptr = ((llen & 0x3F) << 8) | msg[off + 1]
            if not jumped:
                start = off + 2
            off = ptr
            jumped = True
            seen += 1
            if seen > 20:
                raise ValueError("compression loop")
            continue
        off += 1
        labels.append(msg[off : off + llen].decode("ascii"))
        off += llen
    name = (".".join(labels) + ".") if labels else "."
    return name, (start if jumped else off)


def parse_header(msg: bytes) -> tuple[int, int, int, int, int, int]:
    if len(msg) < 12:
        raise ValueError("short DNS header")
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", msg[:12])
    return qid, flags, qd, an, ns, ar


def skip_rr(msg: bytes, off: int) -> tuple[str, int, int, bytes, int]:
    owner, off = decode_name(msg, off)
    rtype, clas, ttl, rdlen = struct.unpack("!HHIH", msg[off : off + 10])
    off += 10
    rdata = msg[off : off + rdlen]
    return owner, rtype, clas, rdata, off + rdlen


def key_tag(flags: int, protocol: int, alg: int, public_key: bytes) -> int:
    rdata = struct.pack("!HBB", flags, protocol, alg) + public_key
    ac = 0
    for i, b in enumerate(rdata):
        ac += b << 8 if i % 2 == 0 else b
    ac += ac >> 16
    return ac & 0xFFFF


def load_bind_key(base: str, signer_name: str) -> tuple[Ed25519PrivateKey, int, int]:
    key_path = base if base.endswith(".key") else base + ".key"
    priv_path = key_path[: -len(".key")] + ".private"
    flags = protocol = alg = None
    public = b""
    with open(key_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.split(";", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            i = 0
            i += 1  # owner
            if i < len(parts) and parts[i].isdigit():
                i += 1
            if i < len(parts) and parts[i].upper() == "IN":
                i += 1
            if i >= len(parts) or parts[i].upper() not in ("KEY", "DNSKEY"):
                continue
            i += 1
            flags = int(parts[i])
            protocol = int(parts[i + 1])
            alg = int(parts[i + 2])
            public = base64.b64decode("".join(parts[i + 3 :]))
            break
    if flags is None or protocol != 3 or alg != 15:
        raise SystemExit(f"expected Ed25519 SIG(0) KEY in {key_path}")
    fields: dict[str, str] = {}
    with open(priv_path, encoding="utf-8") as fh:
        for line in fh:
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            fields[k.strip()] = v.strip()
    seed = base64.b64decode(fields["PrivateKey"])
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    tag = key_tag(flags, protocol, alg, public)
    _ = signer_name
    return priv, alg, tag


def build_query(qid: int, qname: str, qtype: int) -> bytes:
    msg = struct.pack("!HHHHHH", qid, 0x0000, 1, 0, 0, 0)
    msg += encode_name(qname) + struct.pack("!HH", qtype, CLASS_IN)
    return msg


def build_update_add_a(qid: int, zone: str, owner: str, ipv4: str, ttl: int = 300) -> bytes:
    flags = (OPCODE_UPDATE & 0x0F) << 11
    msg = struct.pack("!HHHHHH", qid, flags, 1, 0, 1, 0)
    msg += encode_name(zone) + struct.pack("!HH", T_SOA, CLASS_IN)
    rdata = bytes(int(p) for p in ipv4.split("."))
    if len(rdata) != 4:
        raise SystemExit(f"bad IPv4 {ipv4}")
    msg += encode_name(owner) + struct.pack("!HHIH", T_A, CLASS_IN, ttl, 4) + rdata
    return msg


def sign_sig0(
    msg: bytes,
    priv: Ed25519PrivateKey,
    signer_name: str,
    alg: int,
    tag: int,
    fudge: int = 300,
) -> bytes:
    now = int(time.time())
    prefix = struct.pack("!HBBI", 0, alg, 0, 0)
    prefix += struct.pack("!IIH", now + fudge, now - fudge, tag)
    prefix += encode_name(signer_name)
    signature = priv.sign(prefix + msg)
    rdata = prefix + signature
    out = bytearray(msg)
    out += b"\x00"  # owner root
    out += struct.pack("!HHIH", T_SIG, CLASS_ANY, 0, len(rdata))
    out += rdata
    ar = struct.unpack("!H", out[10:12])[0] + 1
    out[10:12] = struct.pack("!H", ar)
    return bytes(out)


def tsig_variables(key_name: str, time_signed: int, fudge: int) -> bytes:
    v = encode_name(key_name) + struct.pack("!HI", CLASS_ANY, 0)
    v += encode_name("hmac-sha512.")
    v += struct.pack("!HIH", (time_signed >> 32) & 0xFFFF, time_signed & 0xFFFFFFFF, fudge)
    v += struct.pack("!HH", 0, 0)
    return v


def append_tsig(msg: bytes, key_name: str, secret: bytes, fudge: int = 300) -> bytes:
    now = int(time.time())
    mac = hmac.new(secret, msg + tsig_variables(key_name, now, fudge), hashlib.sha512).digest()
    qid = struct.unpack("!H", msg[:2])[0]
    rdata = encode_name("hmac-sha512.")
    rdata += struct.pack("!HIH", (now >> 32) & 0xFFFF, now & 0xFFFFFFFF, fudge)
    rdata += struct.pack("!H", len(mac)) + mac
    rdata += struct.pack("!HHH", qid, 0, 0)
    out = bytearray(msg)
    out += encode_name(key_name)
    out += struct.pack("!HHIH", T_TSIG, CLASS_ANY, 0, len(rdata))
    out += rdata
    ar = struct.unpack("!H", out[10:12])[0] + 1
    out[10:12] = struct.pack("!H", ar)
    return bytes(out)


def tcp_exchange(server: str, port: int, payload: bytes, axfr: bool) -> list[bytes]:
    host = socket.gethostbyname(server)
    sock = socket.create_connection((host, port), 10)
    try:
        sock.sendall(struct.pack("!H", len(payload)) + payload)
        messages: list[bytes] = []
        soa_seen = 0
        deadline = time.time() + 15
        while time.time() < deadline:
            hdr = recvn(sock, 2)
            n = struct.unpack("!H", hdr)[0]
            body = recvn(sock, n)
            messages.append(body)
            if not axfr:
                break
            soa_seen += count_soa(body)
            if soa_seen >= 2:
                break
            flags = struct.unpack("!H", body[2:4])[0]
            if (flags & 0x0F) != 0:
                break
        return messages
    finally:
        sock.close()


def recvn(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("short read")
        buf += chunk
    return buf


def count_soa(msg: bytes) -> int:
    _, _, qd, an, ns, ar = parse_header(msg)
    off = 12
    for _ in range(qd):
        _, off = decode_name(msg, off)
        off += 4
    n = 0
    for _ in range(an + ns + ar):
        _, rtype, _, _, off = skip_rr(msg, off)
        if rtype == T_SOA:
            n += 1
    return n


def answers(msg: bytes) -> Iterable[tuple[str, int, bytes]]:
    _, _, qd, an, ns, ar = parse_header(msg)
    off = 12
    for _ in range(qd):
        _, off = decode_name(msg, off)
        off += 4
    for _ in range(an):
        owner, rtype, _, rdata, off = skip_rr(msg, off)
        yield owner, rtype, rdata
    for _ in range(ns + ar):
        _, _, _, _, off = skip_rr(msg, off)


def rcode_of(msg: bytes) -> int:
    return struct.unpack("!H", msg[2:4])[0] & 0x0F


def load_tsig_secret(path: str) -> bytes:
    raw = open(path, encoding="utf-8").read().strip()
    return base64.b64decode(raw)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--server", default="signer")
    p.add_argument("--port", type=int, default=53)
    p.add_argument("--key", default="/keys/sig0/lab")
    p.add_argument("--name", default="xfer-sig0.lab.")
    p.add_argument("--tsig-name", default="xfer.lab.")
    p.add_argument("--tsig-secret-file", default="/secrets/xfer.b64")
    p.add_argument(
        "action",
        choices=("soa", "axfr", "update", "mixed-axfr", "mixed-update"),
    )
    p.add_argument("zone")
    p.add_argument("owner", nargs="?")
    p.add_argument("ipv4", nargs="?")
    args = p.parse_args()

    priv, alg, tag = load_bind_key(args.key, args.name)
    qid = int.from_bytes(os.urandom(2), "big") or 1
    zone = args.zone if args.zone.endswith(".") else args.zone + "."

    if args.action in ("soa", "axfr", "mixed-axfr"):
        qtype = T_SOA if args.action == "soa" else T_AXFR
        wire = build_query(qid, zone, qtype)
    else:
        if not args.owner or not args.ipv4:
            raise SystemExit("update needs OWNER and IPv4")
        owner = args.owner if args.owner.endswith(".") else args.owner + "."
        wire = build_update_add_a(qid, zone, owner, args.ipv4)

    signed = sign_sig0(wire, priv, args.name, alg, tag)
    if args.action.startswith("mixed-"):
        secret = load_tsig_secret(args.tsig_secret_file)
        signed = append_tsig(signed, args.tsig_name, secret)

    axfr = args.action in ("axfr", "mixed-axfr")
    replies = tcp_exchange(args.server, args.port, signed, axfr=axfr)
    if not replies:
        print("NO_REPLY", file=sys.stderr)
        return 1
    rc = rcode_of(replies[0])
    print(f"rcode={RCODE_NAME.get(rc, rc)}")
    if axfr and rc == RCODE_NOERROR:
        for msg in replies:
            for owner, rtype, rdata in answers(msg):
                if rtype == T_A and len(rdata) == 4:
                    ip = ".".join(str(b) for b in rdata)
                    print(f"{owner} A {ip}")
                elif rtype == T_SOA:
                    print(f"{owner} SOA")
    return 0 if rc == RCODE_NOERROR else 2


if __name__ == "__main__":
    sys.exit(main())
