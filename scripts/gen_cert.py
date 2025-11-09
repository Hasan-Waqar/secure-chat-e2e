# scripts/gen_cert.py

import os
import sys
from datetime import datetime, timedelta
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

# --- Configuration ---
# CA files from the previous step
CA_PRIVATE_KEY_PATH = "certs/ca_private_key.pem"
CA_CERTIFICATE_PATH = "certs/ca_certificate.pem"
CA_KEY_PASSWORD = b"your-strong-ca-password"  # Must be the same password used in gen_ca.py

# Ensure the 'certs' directory exists
os.makedirs("certs", exist_ok=True)


def load_ca():
    """Loads the CA private key and certificate from files."""
    print("Loading CA private key and certificate...")
    try:
        with open(CA_PRIVATE_KEY_PATH, "rb") as f:
            ca_private_key = serialization.load_pem_private_key(
                f.read(),
                password=CA_KEY_PASSWORD,
            )
        
        with open(CA_CERTIFICATE_PATH, "rb") as f:
            ca_cert = x509.load_pem_x509_certificate(f.read())
            
        return ca_private_key, ca_cert
    except FileNotFoundError as e:
        print(f"Error: {e}. Make sure you have generated the CA files using gen_ca.py first.")
        sys.exit(1)
    except Exception as e:
        print(f"An error occurred while loading CA files: {e}")
        sys.exit(1)


def generate_certificate(entity_type, common_name, ca_private_key, ca_cert):
    """
    Generates a private key and a certificate for a given entity (server or client)
    and signs it with the CA's key.
    
    Args:
        entity_type (str): "server" or "client".
        common_name (str): The CN for the certificate (e.g., "localhost" for server).
        ca_private_key: The loaded CA private key object.
        ca_cert: The loaded CA certificate object.
    """
    print(f"Generating key and certificate for {entity_type} ({common_name})...")
    
    # 1. Generate a new private key for the entity
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    # 2. Define certificate attributes
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"PK"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, u"Islamabad"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, u"Islamabad"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"SecureChat Inc."),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name), # Crucial for identity
    ])
    
    # 3. Build the certificate, using the CA's details as the issuer
    builder = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        ca_cert.subject  # The issuer is the CA
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.utcnow()
    ).not_valid_after(
        # Certificates are valid for 1 year
        datetime.utcnow() + timedelta(days=365)
    )

    # --- MODIFICATION: Using direct OIDs to avoid AttributeError ---
    # The OID "1.3.6.1.5.5.7.3.1" is the universal identifier for Server Authentication.
    # The OID "1.3.6.1.5.5.7.3.2" is the universal identifier for Client Authentication.
    if entity_type == "server":
         builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.ObjectIdentifier("1.3.6.1.5.5.7.3.1")]),
            critical=False
         )
    elif entity_type == "client":
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.ObjectIdentifier("1.3.6.1.5.5.7.3.2")]),
            critical=False
        )

    # 4. Sign the certificate with the CA's private key
    certificate = builder.sign(ca_private_key, hashes.SHA256())

    # 5. Save the entity's private key and new certificate
    key_path = f"certs/{entity_type}_{common_name.replace('.', '_')}_private_key.pem"
    cert_path = f"certs/{entity_type}_{common_name.replace('.', '_')}_certificate.pem"
    
    with open(key_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))
    
    with open(cert_path, "wb") as f:
        f.write(certificate.public_bytes(serialization.Encoding.PEM))
        
    print(f"  - Private key saved to: {key_path}")
    print(f"  - Certificate saved to: {cert_path}")

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python scripts/gen_cert.py <server|client> <common_name>")
        print("Example (server): python scripts/gen_cert.py server localhost")
        print("Example (client): python scripts/gen_cert.py client hasan")
        sys.exit(1)

    entity = sys.argv[1].lower()
    cn = sys.argv[2]

    if entity not in ["server", "client"]:
        print("Error: Entity type must be 'server' or 'client'.")
        sys.exit(1)
    
    ca_key, ca_certificate = load_ca()
    generate_certificate(entity, cn, ca_key, ca_certificate)
    print("\nCertificate generation complete.")