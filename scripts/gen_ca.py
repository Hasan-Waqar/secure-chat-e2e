# scripts/gen_ca.py

import os
from datetime import datetime, timedelta
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

# --- Configuration ---
CA_PRIVATE_KEY_PATH = "certs/ca_private_key.pem"
CA_CERTIFICATE_PATH = "certs/ca_certificate.pem"
CA_KEY_PASSWORD = b"your-strong-ca-password" # Use a strong, unique password

# Ensure the 'certs' directory exists
os.makedirs("certs", exist_ok=True)

def generate_ca():
    """
    Generates a new private key and a self-signed certificate for the Root CA.
    This function is a one-time setup for the entire PKI.
    """
    print("Generating CA private key and self-signed certificate...")

    # 1. Generate a new RSA private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    # 2. Save the private key to a file, encrypted with a password
    with open(CA_PRIVATE_KEY_PATH, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(CA_KEY_PASSWORD),
        ))
    print(f"CA private key saved to {CA_PRIVATE_KEY_PATH}")

    # 3. Define the certificate's subject and issuer (they are the same for a self-signed CA)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"PK"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, u"Islamabad"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, u"Islamabad"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"SecureChat Inc."),
        x509.NameAttribute(NameOID.COMMON_NAME, u"SecureChat Root CA"),
    ])

    # 4. Build the certificate
    # The certificate is valid from now for 10 years
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.utcnow()
    ).not_valid_after(
        # Valid for 10 years
        datetime.utcnow() + timedelta(days=3650)
    ).add_extension(
        # Mark this as a CA certificate
        x509.BasicConstraints(ca=True, path_length=None), critical=True,
    ).sign(private_key, hashes.SHA256()) # Sign it with its own private key

    # 5. Save the certificate to a file
    with open(CA_CERTIFICATE_PATH, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    
    print(f"CA certificate saved to {CA_CERTIFICATE_PATH}")
    print("\nCA setup complete. Securely store the CA_KEY_PASSWORD.")

if __name__ == "__main__":
    # Check if CA files already exist to avoid overwriting
    if os.path.exists(CA_PRIVATE_KEY_PATH) or os.path.exists(CA_CERTIFICATE_PATH):
        print("CA files already exist. If you want to regenerate them, please delete the old files first.")
    else:
        generate_ca()