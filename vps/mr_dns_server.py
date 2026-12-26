#!/usr/bin/env python3
"""
MR DNS Tunnel server.

Wire format (MUST stay byte-for-byte identical to MrDnsProtocol.kt / MrDnsClient.kt / MrDnsTunnel.kt):

Upstream query name (device -> VPS):
    <type>.<b32-label>[.<b32-label>...].<sid-or-"new">.t.<domain>
  type: 'h' hello/auth, 'd' data fragment, 'p' poll, 'k' keepalive
  b32 payload (after joining labels and base32-decoding) = 8-byte frame header + AES-GCM ciphertext
  (HELLO's payload is NOT framed the same way -- see handle_hello)

Downstream TXT answer (VPS -> device), raw bytes, no base32:
  HELLO ack : 8 bytes session id (ascii) + 8 bytes server nonce + 1 byte ok-flag(1) = 17 bytes
  DATA  ack : 1 byte 0x01
  POLL  ack : 1 byte 0x00 (nothing queued) OR 8-byte frame header + AES-GCM ciphertext (has data)
  KEEPALIVE ack: 1 byte 0x01

frame header (8 bytes): seq_hi, seq_lo, fragIndex, fragTotal, flags(bit0=MORE_PENDING), 0,0,0
AES-GCM IV = sha256(sessionSalt + bytes([seq_hi, seq_lo, fragIndex]))[:12]
sessionKey  = sha256(secret_utf8 + clientNonce(8) + serverNonce(8))
sessionSalt = sha256(clientNonce(8) + serverNonce(8))
HELLO auth tag = HMAC-SHA256(secret_utf8, clientNonce(8))   (32 bytes)

LIMITATIONS (stated explicitly, per the "don't claim it works if untested" requirement):
  - This has been written to match the Android client's wire format exactly, but has NOT been
    run end-to-end against a real phone/VPS pair in this environment (no device, no live VPS,
    no network egress available here). Test with `Test DNS` / `Test Tunnel` in the app, then a
    real `Connect`, and watch this process's logs (journalctl -u mr-dns -f) before trusting it
    with real traffic.
  - Single active session is fully supported; a second concurrent client session will work for
    its own queries, but downstream TUN traffic is dispatched to whichever session's assigned
    tunnel IP matches the destination IP of the packet coming back from the internet (so give
    each client a distinct TUN_CLIENT_IP below if you ever run more than one phone at once).
"""
import argparse
import fcntl
import hashlib
import hmac
import logging
import os
import secrets
import socket
import string
import struct
import threading
import time
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

LOG = logging.getLogger("mr-dns")

B32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
B32_LOOKUP = {c: i for i, c in enumerate(B32_ALPHABET)}

HEADER_LEN = 8
FLAG_MORE_PENDING = 0x01
MAX_DOWNSTREAM_PLAINTEXT = 200  # keeps header+ciphertext+tag under 255 bytes (fits one TXT string)

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000


def b32_encode(data: bytes) -> str:
    out = []
    buf = 0
    bits = 0
    for byte in data:
        buf = (buf << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append(B32_ALPHABET[(buf >> bits) & 0x1F])
    if bits > 0:
        out.append(B32_ALPHABET[(buf << (5 - bits)) & 0x1F])
    return "".join(out)


def b32_decode(text: str) -> bytes:
    out = bytearray()
    buf = 0
    bits = 0
    for ch in text:
        v = B32_LOOKUP.get(ch)
        if v is None:
            continue
        buf = (buf << 5) | v
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((buf >> bits) & 0xFF)
    return bytes(out)


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def iv_for(session_salt: bytes, seq: int, frag_index: int) -> bytes:
    digest = sha256(session_salt, bytes([(seq >> 8) & 0xFF, seq & 0xFF, frag_index & 0xFF]))
    return digest[:12]


def build_frame_header(seq: int, frag_index: int, frag_total: int, more_pending: bool) -> bytes:
    return bytes([(seq >> 8) & 0xFF, seq & 0xFF, frag_index & 0xFF, frag_total & 0xFF,
                  FLAG_MORE_PENDING if more_pending else 0, 0, 0, 0])


def parse_frame_header(data: bytes):
    seq = (data[0] << 8) | data[1]
    frag_index = data[2]
    frag_total = data[3]
    more = bool(data[4] & FLAG_MORE_PENDING)
    return seq, frag_index, frag_total, more


@dataclass
class Session:
    sid: str
    key: bytes
    salt: bytes
    client_tun_ip: str
    last_seen: float = field(default_factory=time.time)
    reassembly: dict = field(default_factory=dict)       # upstream: seq -> [chunk|None, ...]
    down_queue: list = field(default_factory=list)        # queued whole IP packets awaiting delivery
    pending_frames: list = field(default_factory=list)    # pre-fragmented, encrypted, ready to send
    down_seq: int = 0


class MrDnsServer:
    def __init__(self, domain: str, secret: str, listen_port: int, tun_name: str, tun_client_ip: str):
        self.domain_labels = [l.lower() for l in domain.strip(".").split(".")]
        self.secret = secret.encode("utf-8")
        self.listen_port = listen_port
        self.tun_name = tun_name
        self.tun_client_ip = tun_client_ip  # the IP the Android client assigns itself on its TUN
        self.sessions: dict[str, Session] = {}
        self.lock = threading.Lock()
        self.tun_fd = self._open_tun(tun_name)

    # ---- TUN device ----
    def _open_tun(self, name: str) -> int:
        fd = os.open("/dev/net/tun", os.O_RDWR)
        ifr = struct.pack("16sH", name.encode()[:15], IFF_TUN | IFF_NO_PI)
        fcntl.ioctl(fd, TUNSETIFF, ifr)
        LOG.info("TUN interface '%s' opened (fd=%d)", name, fd)
        return fd

    def tun_reader_loop(self):
        while True:
            try:
                packet = os.read(self.tun_fd, 65535)
            except OSError as e:
                LOG.error("TUN read error: %s", e)
                time.sleep(0.5)
                continue
            if not packet:
                continue
            dest_ip = socket.inet_ntoa(packet[16:20]) if len(packet) >= 20 else None
            with self.lock:
                target = None
                for s in self.sessions.values():
                    if s.client_tun_ip == dest_ip:
                        target = s
                        break
                if target is None and len(self.sessions) == 1:
                    target = next(iter(self.sessions.values()))  # single-session fallback
                if target is not None:
                    target.down_queue.append(packet)

    # ---- Query name parsing ----
    def _split_and_strip_domain(self, qname: str):
        labels = [l.lower() for l in qname.strip(".").split(".")]
        n = len(self.domain_labels)
        if len(labels) <= n or labels[-n:] != self.domain_labels:
            return None
        return labels[:-n]

    # ---- Handlers (return raw TXT payload bytes, or None to send empty/NXDOMAIN-ish ack) ----
    def handle_query(self, qname: str) -> bytes:
        rest = self._split_and_strip_domain(qname)
        if not rest or len(rest) < 3 or rest[-1] != "t":
            return b"\x00"  # not ours / malformed -- harmless 1-byte ack, never raises on client probes
        sid_or_new = rest[-2]
        body = rest[:-2]
        if not body:
            return b"\x00"
        msg_type = body[0]
        b32_labels = body[1:]

        if msg_type == "h":
            return self.handle_hello(b32_labels)
        if msg_type == "d":
            return self.handle_data(sid_or_new, b32_labels)
        if msg_type == "p":
            return self.handle_poll(sid_or_new)
        if msg_type == "k":
            return self.handle_keepalive(sid_or_new)
        return b"\x00"

    def handle_hello(self, b32_labels) -> bytes:
        payload = b32_decode("".join(b32_labels))
        if len(payload) < 40:
            LOG.warning("HELLO payload too short (%d bytes)", len(payload))
            return bytes(17)  # ok-flag stays 0 -> client treats as auth failure
        client_nonce = payload[0:8]
        auth_tag = payload[8:40]
        expected = hmac.new(self.secret, client_nonce, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, auth_tag):
            LOG.warning("HELLO auth failed (bad secret)")
            return bytes(17)
        server_nonce = secrets.token_bytes(8)
        sid = "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(8))
        key = sha256(self.secret, client_nonce, server_nonce)
        salt = sha256(client_nonce, server_nonce)
        with self.lock:
            self.sessions[sid] = Session(sid=sid, key=key, salt=salt, client_tun_ip=self.tun_client_ip)
        LOG.info("new session %s authenticated", sid)
        return sid.encode("ascii") + server_nonce + bytes([1])

    def _get_session(self, sid: str):
        with self.lock:
            s = self.sessions.get(sid)
            if s:
                s.last_seen = time.time()
            return s

    def handle_data(self, sid: str, b32_labels) -> bytes:
        session = self._get_session(sid)
        if session is None:
            return b"\x00"
        frame = b32_decode("".join(b32_labels))
        if len(frame) < HEADER_LEN:
            return b"\x00"
        seq, frag_index, frag_total, _ = parse_frame_header(frame)
        ciphertext = frame[HEADER_LEN:]
        try:
            iv = iv_for(session.salt, seq, frag_index)
            plain = AESGCM(session.key).decrypt(iv, ciphertext, None)
        except Exception as e:
            LOG.warning("decrypt failed for session %s seq %d frag %d: %s", sid, seq, frag_index, e)
            return b"\x01"  # ack anyway -- client doesn't inspect DATA acks, avoid pointless retries
        with self.lock:
            slots = session.reassembly.setdefault(seq, [None] * frag_total)
            if frag_index < len(slots):
                slots[frag_index] = plain
            if all(s is not None for s in slots):
                del session.reassembly[seq]
                ip_packet = b"".join(slots)
                try:
                    os.write(self.tun_fd, ip_packet)
                except OSError as e:
                    LOG.error("TUN write failed: %s", e)
        return b"\x01"

    def handle_poll(self, sid: str) -> bytes:
        session = self._get_session(sid)
        if session is None:
            return b"\x00"
        with self.lock:
            if not session.pending_frames:
                if not session.down_queue:
                    return b"\x00"
                ip_packet = session.down_queue.pop(0)
                seq = session.down_seq = (session.down_seq + 1) & 0xFFFF
                chunks = [ip_packet[i:i + MAX_DOWNSTREAM_PLAINTEXT]
                          for i in range(0, len(ip_packet), MAX_DOWNSTREAM_PLAINTEXT)] or [b""]
                total = min(len(chunks), 255)
                for idx, chunk in enumerate(chunks):
                    iv = iv_for(session.salt, seq, idx)
                    cipher = AESGCM(session.key).encrypt(iv, chunk, None)
                    session.pending_frames.append((seq, idx, total, cipher))
            seq, idx, total, cipher = session.pending_frames.pop(0)
            more = bool(session.pending_frames) or bool(session.down_queue)
            header = build_frame_header(seq, idx, total, more)
            return header + cipher

    def handle_keepalive(self, sid: str) -> bytes:
        session = self._get_session(sid)
        return b"\x01" if session else b"\x00"


# ---------------- Minimal raw DNS message parsing (mirrors MrDnsWire.kt) ----------------

def read_name(buf: bytes, pos: int):
    labels = []
    while True:
        length = buf[pos]
        if length == 0:
            return labels, pos + 1
        if (length & 0xC0) == 0xC0:
            return labels, pos + 2
        labels.append(buf[pos + 1:pos + 1 + length].decode("ascii", errors="replace"))
        pos += 1 + length


def build_txt_response(query: bytes, qname_end: int, txt_payload: bytes) -> bytes:
    qid = query[0:2]
    header = qid + bytes([0x81, 0x80]) + struct.pack(">HHHH", 1, 1, 0, 0)
    question = query[12:qname_end]  # name + qtype(2) + qclass(2), copied verbatim
    answer_name = b"\xc0\x0c"  # pointer back to the question name
    rtype_class_ttl = struct.pack(">HHI", 16, 1, 0)  # TXT, IN, TTL=0
    rdata = bytes([min(len(txt_payload), 255)]) + txt_payload[:255]
    rdlength = struct.pack(">H", len(rdata))
    return header + question + answer_name + rtype_class_ttl + rdlength + rdata


def handle_raw_dns(server: "MrDnsServer", query: bytes) -> bytes | None:
    if len(query) < 12:
        return None
    qdcount = struct.unpack(">H", query[4:6])[0]
    if qdcount < 1:
        return None
    labels, pos = read_name(query, 12)
    qname = ".".join(labels)
    pos += 4  # qtype + qclass
    try:
        payload = server.handle_query(qname)
    except Exception:
        LOG.exception("handler crashed for qname=%s", qname)
        payload = b"\x00"
    return build_txt_response(query, pos, payload)


def udp_loop(server: MrDnsServer, port: int):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    LOG.info("UDP/%d listening", port)
    while True:
        data, addr = sock.recvfrom(4096)
        resp = handle_raw_dns(server, data)
        if resp:
            sock.sendto(resp, addr)


def tcp_loop(server: MrDnsServer, port: int):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.listen(16)
    LOG.info("TCP/%d listening", port)
    while True:
        conn, addr = sock.accept()
        threading.Thread(target=_handle_tcp_client, args=(server, conn), daemon=True).start()


def _handle_tcp_client(server: MrDnsServer, conn: socket.socket):
    try:
        with conn:
            length_bytes = conn.recv(2)
            if len(length_bytes) < 2:
                return
            length = struct.unpack(">H", length_bytes)[0]
            data = b""
            while len(data) < length:
                chunk = conn.recv(length - len(data))
                if not chunk:
                    return
                data += chunk
            resp = handle_raw_dns(server, data)
            if resp:
                conn.sendall(struct.pack(">H", len(resp)) + resp)
    except Exception:
        LOG.exception("TCP client handling failed")


def main():
    parser = argparse.ArgumentParser(description="MR DNS Tunnel server")
    parser.add_argument("--domain", required=True, help="DNS Tunnel Domain, e.g. tun.example.com")
    parser.add_argument("--secret", required=True, help="Authentication Password / Secret (shared with the app)")
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--tun-name", default="mrdns0")
    parser.add_argument("--tun-client-ip", default="10.11.0.2",
                         help="Must match the IP the Android app assigns its TUN (addAddress in DnsVpnService.kt)")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    server = MrDnsServer(args.domain, args.secret, args.port, args.tun_name, args.tun_client_ip)

    threading.Thread(target=server.tun_reader_loop, daemon=True).start()
    threading.Thread(target=tcp_loop, args=(server, args.port), daemon=True).start()
    udp_loop(server, args.port)  # blocks


if __name__ == "__main__":
    main()
