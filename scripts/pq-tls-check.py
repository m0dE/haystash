#!/usr/bin/env python3
"""Does a TLS server accept the hybrid post-quantum key exchange X25519MLKEM768?

    python3 -I scripts/pq-tls-check.py HOST [PORT]

Standard library only. Sends one TLS 1.3 ClientHello that lists only group 0x11EC
(X25519MLKEM768) with an empty key_share, so no key material has to be made here:

- a server that supports the group answers with a HelloRetryRequest naming 0x11ec;
- a server that does not answers with a handshake_failure alert.

Exit status: 0 supported, 1 not supported, 2 the probe itself failed (no connection, or an
answer that is neither of the above).
"""

import os
import socket
import struct
import sys

X25519MLKEM768 = 0x11EC

# ServerHello.random of a HelloRetryRequest (RFC 8446 §4.1.3): SHA-256 of "HelloRetryRequest".
HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

ALERTS = {40: "handshake_failure", 47: "illegal_parameter", 70: "protocol_version", 80: "internal_error"}


def ext(kind: int, data: bytes) -> bytes:
    return struct.pack(">HH", kind, len(data)) + data


def client_hello(host: str, group: int) -> bytes:
    name = host.encode("idna")
    exts = b"".join(
        [
            ext(0, struct.pack(">HBH", len(name) + 3, 0, len(name)) + name),  # server_name
            ext(10, struct.pack(">HH", 2, group)),  # supported_groups: only this one
            ext(51, struct.pack(">H", 0)),  # key_share: empty, forces a HelloRetryRequest
            ext(43, b"\x02\x03\x04"),  # supported_versions: TLS 1.3
            # signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256,
            # rsa_pkcs1_sha256, ecdsa_secp384r1_sha384
            ext(13, struct.pack(">H", 8) + bytes.fromhex("0403080404010503")),
        ]
    )
    body = (
        b"\x03\x03"  # legacy_version TLS 1.2
        + os.urandom(32)  # random
        + b"\x20" + os.urandom(32)  # legacy_session_id (middlebox compatibility)
        + struct.pack(">H", 6) + bytes.fromhex("130113021303")  # TLS 1.3 cipher suites
        + b"\x01\x00"  # compression: null
        + struct.pack(">H", len(exts)) + exts
    )
    handshake = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def read_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("the server closed the connection")
        buf += chunk
    return buf


def hrr_selected_group(msg: bytes):
    """The key_share group a HelloRetryRequest selects, or None if `msg` is not one."""
    # Handshake header: type(1) length(3); ServerHello: version(2) random(32) session_id ...
    if len(msg) < 38 or msg[0] != 2 or msg[6:38] != HRR_RANDOM:
        return None
    i = 38
    i += 1 + msg[i]  # legacy_session_id_echo
    i += 2 + 1  # cipher_suite, legacy_compression_method
    (ext_len,) = struct.unpack_from(">H", msg, i)
    i += 2
    end = i + ext_len
    while i + 4 <= end:
        kind, size = struct.unpack_from(">HH", msg, i)
        i += 4
        if kind == 51 and size == 2:  # key_share in a HelloRetryRequest: selected_group
            return struct.unpack_from(">H", msg, i)[0]
        i += size
    return None


def probe(host: str, port: int) -> int:
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            sock.sendall(client_hello(host, X25519MLKEM768))
            kind, _, length = struct.unpack(">BHH", read_exact(sock, 5))
            payload = read_exact(sock, length)
    except (OSError, ConnectionError) as e:
        print(f"{host}:{port}: probe failed: {e}")
        return 2
    if kind == 0x15 and len(payload) >= 2:
        name = ALERTS.get(payload[1], f"alert {payload[1]}")
        print(f"{host}:{port}: X25519MLKEM768 NOT supported (server sent {name})")
        return 1
    if kind == 0x16:
        group = hrr_selected_group(payload)
        if group == X25519MLKEM768:
            print(f"{host}:{port}: X25519MLKEM768 supported (HelloRetryRequest selects 0x{group:04x})")
            return 0
        if group is not None:
            print(f"{host}:{port}: X25519MLKEM768 NOT supported (server asked for 0x{group:04x})")
            return 1
    print(f"{host}:{port}: probe failed: unexpected answer {bytes([kind]).hex()} {payload[:16].hex()}")
    return 2


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    port = int(sys.argv[2]) if len(sys.argv) == 3 else 443
    return probe(sys.argv[1], port)


if __name__ == "__main__":
    sys.exit(main())
