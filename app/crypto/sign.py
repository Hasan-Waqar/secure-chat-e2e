# app/crypto/sign.py
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.exceptions import InvalidSignature

def sign(private_key, data):
    return private_key.sign(data, asym_padding.PKCS1v15(), hashes.SHA256())

def verify(public_key, signature, data):
    public_key.verify(signature, data, asym_padding.PKCS1v15(), hashes.SHA256())
    return True