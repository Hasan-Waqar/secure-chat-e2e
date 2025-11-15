# scripts/gen_bad_cert.py
# This script creates a self-signed certificate for testing purposes.
# It is NOT signed by our CA.

import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

print("Generating a bad (self-signed) certificate and key...")

# Generate a new private key for the "attacker"
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

# Save the private key
with open("certs/bad_key.pem", "wb") as f:
    f.write(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ))

# Create a self-signed certificate
subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, u"attacker")])

cert = x509.CertificateBuilder().subject_name(
    subject
).issuer_name(
    issuer # It is its own issuer
).public_key(
    private_key.public_key()
).serial_number(
    x509.random_serial_number()
).not_valid_before(
    datetime.datetime.utcnow()
).not_valid_after(
    datetime.datetime.utcnow() + datetime.timedelta(days=10)
).sign(private_key, hashes.SHA256()) # Signs itself with its own key

# Save the self-signed certificate
with open("certs/bad_cert.pem", "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))

print("Created certs/bad_key.pem and certs/bad_cert.pem.")