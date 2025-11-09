# pki_utils.py

import hashlib
import os
import socket
import hmac
from datetime import datetime, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding # Renamed for clarity
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding


def recv_exact(sock, num_bytes):
    """Reliably receives a specific number of bytes from a socket."""
    chunks = []
    bytes_recd = 0
    while bytes_recd < num_bytes:
        chunk = sock.recv(min(num_bytes - bytes_recd, 2048))
        if chunk == b'':
            raise ConnectionError("Socket connection broken")
        chunks.append(chunk)
        bytes_recd += len(chunk)
    return b''.join(chunks)


class CertificateValidationError(Exception):
    """Custom exception for certificate validation errors."""
    pass


def validate_certificate(cert_to_validate: x509.Certificate, ca_cert: x509.Certificate, expected_cn: str):
    """Validates a certificate against a CA certificate and an expected Common Name."""
    now_utc = datetime.now(timezone.utc)
    if now_utc < cert_to_validate.not_valid_before_utc or now_utc > cert_to_validate.not_valid_after_utc:
        raise CertificateValidationError("Certificate is expired or not yet valid.")
    
    subject_cn = cert_to_validate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    if subject_cn != expected_cn:
        raise CertificateValidationError(f"Invalid Common Name. Expected '{expected_cn}', but got '{subject_cn}'.")
        
    try:
        ca_public_key = ca_cert.public_key()
        ca_public_key.verify(
            cert_to_validate.signature,
            cert_to_validate.tbs_certificate_bytes,
            asym_padding.PKCS1v15(),
            cert_to_validate.signature_hash_algorithm,
        )
    except InvalidSignature:
        raise CertificateValidationError("Certificate signature is invalid. Not signed by the trusted CA.")
    
    print(f"Certificate for '{subject_cn}' validated successfully.")


P = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF
G = 2
PN = dh.DHParameterNumbers(P, G)
PARAMS = PN.parameters()


def derive_aes_key(shared_secret: bytes) -> bytes:
    """Derives a 16-byte AES key from the DH shared secret using SHA-256."""
    digest = hashlib.sha256(shared_secret).digest()
    return digest[:16]


def perform_dh_exchange_server(conn):
    """Server side of the DH key exchange. Returns the derived AES key."""
    client_key_len_bytes = recv_exact(conn, 4)
    client_key_len = int.from_bytes(client_key_len_bytes, 'big')
    client_public_key_bytes = recv_exact(conn, client_key_len)
    client_public_key = serialization.load_der_public_key(client_public_key_bytes)

    server_private_key = PARAMS.generate_private_key()
    server_public_key = server_private_key.public_key()
    server_public_key_bytes = server_public_key.public_bytes(
        encoding=serialization.Encoding.DER, format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    server_key_len_bytes = len(server_public_key_bytes).to_bytes(4, 'big')
    conn.sendall(server_key_len_bytes)
    conn.sendall(server_public_key_bytes)

    shared_secret = server_private_key.exchange(client_public_key)
    return derive_aes_key(shared_secret)


def perform_dh_exchange_client(sock):
    """Client side of the DH key exchange. Returns the derived AES key."""
    client_private_key = PARAMS.generate_private_key()
    client_public_key = client_private_key.public_key()
    client_public_key_bytes = client_public_key.public_bytes(
        encoding=serialization.Encoding.DER, format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    client_key_len_bytes = len(client_public_key_bytes).to_bytes(4, 'big')
    sock.sendall(client_key_len_bytes)
    sock.sendall(client_public_key_bytes)

    server_key_len_bytes = recv_exact(sock, 4)
    server_key_len = int.from_bytes(server_key_len_bytes, 'big')
    server_public_key_bytes = recv_exact(sock, server_key_len)
    server_public_key = serialization.load_der_public_key(server_public_key_bytes)

    shared_secret = client_private_key.exchange(server_public_key)
    return derive_aes_key(shared_secret)


def encrypt_aes(key, plaintext):
    """Encrypts plaintext using AES-128-CBC with PKCS#7 padding."""
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    padder = sym_padding.PKCS7(128).padder()
    padded_data = padder.update(plaintext) + padder.finalize()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    return iv + ciphertext


def decrypt_aes(key, iv_and_ciphertext):
    """Decrypts ciphertext using AES-128-CBC with PKCS#7 padding."""
    iv = iv_and_ciphertext[:16]
    ciphertext = iv_and_ciphertext[16:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
    return plaintext


def sign_data(private_key, data):
    """Signs data using the provided RSA private key."""
    return private_key.sign(
        data,
        asym_padding.PKCS1v15(),
        hashes.SHA256()
    )


def verify_signature(public_key, signature, data):
    """
    Verifies a signature against data using the provided public key.
    Returns True if valid, raises InvalidSignature otherwise.
    """
    public_key.verify(
        signature,
        data,
        asym_padding.PKCS1v15(),
        hashes.SHA256()
    )
    return True