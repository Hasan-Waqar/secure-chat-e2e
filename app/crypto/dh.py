# app/crypto/dh.py
import hashlib
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives import serialization
from app.common.utils import recv_exact

P = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF
G = 2
PN = dh.DHParameterNumbers(P, G)
PARAMS = PN.parameters()

def derive_aes_key(shared_secret: bytes) -> bytes:
    return hashlib.sha256(shared_secret).digest()[:16]

def exchange_server(conn):
    client_key_len = int.from_bytes(recv_exact(conn, 4), 'big')
    client_public_key = serialization.load_der_public_key(recv_exact(conn, client_key_len))
    server_private_key = PARAMS.generate_private_key()
    server_public_key_bytes = server_private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER, format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    conn.sendall(len(server_public_key_bytes).to_bytes(4, 'big'))
    conn.sendall(server_public_key_bytes)
    shared_secret = server_private_key.exchange(client_public_key)
    return derive_aes_key(shared_secret)

def exchange_client(sock):
    client_private_key = PARAMS.generate_private_key()
    client_public_key_bytes = client_private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER, format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    sock.sendall(len(client_public_key_bytes).to_bytes(4, 'big'))
    sock.sendall(client_public_key_bytes)
    server_key_len = int.from_bytes(recv_exact(sock, 4), 'big')
    server_public_key = serialization.load_der_public_key(recv_exact(sock, server_key_len))
    shared_secret = client_private_key.exchange(server_public_key)
    return derive_aes_key(shared_secret)