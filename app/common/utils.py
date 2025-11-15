# app/common/utils.py
import time
import base64
import hashlib
import socket

"""Helper signatures: now_ms, b64e, b64d, sha256_hex."""

def now_ms():
    """Returns the current time in milliseconds since the epoch."""
    return int(time.time() * 1000)

def b64e(b: bytes) -> str:
    """Base64 encodes bytes into a string."""
    return base64.b64encode(b).decode('utf-8')

def b64d(s: str) -> bytes:
    """Base64 decodes a string into bytes."""
    return base64.b64decode(s.encode('utf-8'))

def sha256_hex(data: bytes) -> str:
    """Computes the SHA-256 hash of data and returns it as a hex digest string."""
    return hashlib.sha256(data).hexdigest()

def recv_exact(sock, num_bytes):
    """Reliably receives a specific number of bytes from a socket."""
    chunks = []
    bytes_recd = 0
    while bytes_recd < num_bytes:
        chunk = sock.recv(min(num_bytes - bytes_recd, 2048))
        if not chunk:
            raise ConnectionError("Socket connection broken")
        chunks.append(chunk)
        bytes_recd += len(chunk)
    return b''.join(chunks)