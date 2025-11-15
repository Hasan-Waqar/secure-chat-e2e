# app/crypto/pki.py
from datetime import datetime, timezone
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding

class CertificateValidationError(Exception):
    pass

def validate_certificate(cert_to_validate: x509.Certificate, ca_cert: x509.Certificate, expected_cn: str):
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