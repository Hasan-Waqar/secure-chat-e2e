# scripts/verify_offline.py
import json
import hashlib
from cryptography import x509
from cryptography.hazmat.primitives import serialization

# We need the sign/verify functions
# To import them, we need to add the project root to the path
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from app.crypto.sign import verify as verify_signature
from app.common.utils import b64d

def main():
    print("--- Offline Verification Script ---")

    # --- Part 1: Verify a single message from the transcript ---
    print("\n[Part 1: Verifying a single message]")
    try:
        # Load the client's public certificate
        with open("certs/client_hasan_certificate.pem", "rb") as f:
            client_cert = x509.load_pem_x509_certificate(f.read())
        client_public_key = client_cert.public_key()
        print("Loaded client's public key from their certificate.")

        # Read the first line of the transcript
        with open("session_transcript.txt", "r") as f:
            first_line = f.readline().strip()
        
        print(f"Verifying first message line: {first_line}")
        seqno, ts, ct_b64, sig_b64, fingerprint = first_line.split('|')
        
        # Recompute the digest exactly as the client did
        digest_data = str(seqno).encode() + str(ts).encode() + ct_b64.encode()
        recomputed_digest = hashlib.sha256(digest_data).digest()
        print("Recomputed SHA-256 digest of the message metadata.")

        # Get the signature
        signature = b64d(sig_b64)
        
        # Verify the signature against the recomputed digest
        verify_signature(client_public_key, signature, recomputed_digest)
        
        print("[SUCCESS] Message signature is valid. Authenticity and integrity are confirmed.")

    except Exception as e:
        print(f"[FAIL] Message verification failed: {e}")

    # --- Part 2: Verify the session receipt ---
    print("\n[Part 2: Verifying the session receipt]")
    try:
        # Load the full transcript content
        with open("session_transcript.txt", "r") as f:
            full_transcript = f.read()
        
        # Load the client's receipt
        with open("session_receipt_client.json", "r") as f:
            receipt = json.load(f)
        
        print("Loaded transcript and client's session receipt.")
        
        # Recompute the transcript hash
        recomputed_hash = hashlib.sha256(full_transcript.encode()).hexdigest()
        print(f"Recomputed Transcript Hash: {recomputed_hash}")
        
        # Get the hash and signature from the receipt
        hash_from_receipt = receipt['transcript_sha256']
        sig_from_receipt = b64d(receipt['sig'])
        
        if recomputed_hash != hash_from_receipt:
            raise ValueError("Hash mismatch! The transcript file does not match the receipt.")
        
        print("Transcript hash matches the hash in the receipt.")
        
        # Verify the signature over the hash
        verify_signature(client_public_key, sig_from_receipt, hash_from_receipt.encode())

        print("[SUCCESS] Session receipt signature is valid. The entire session is verified.")

    except Exception as e:
        print(f"[FAIL] Session receipt verification failed: {e}")

    # --- Part 3: Show that tampering breaks verification ---
    print("\n[Part 3: Demonstrating that tampering breaks verification]")
    try:
        # Create a tampered transcript
        tampered_transcript = "TAMPERED_DATA\n" + full_transcript
        
        # Try to verify the ORIGINAL receipt against the TAMPERED transcript
        recomputed_tampered_hash = hashlib.sha256(tampered_transcript.encode()).hexdigest()
        print(f"Original Transcript Hash:   {hash_from_receipt}")
        print(f"Tampered Transcript Hash: {recomputed_tampered_hash}")
        
        if recomputed_tampered_hash == hash_from_receipt:
            print("[FAIL] Tampering was not detected! Hash remained the same.")
        else:
            print("[SUCCESS] Tampering detected! The hash of the transcript has changed, so the original signature is now invalid.")

    except Exception as e:
        print(f"[FAIL] An unexpected error occurred during the tampering test: {e}")

if __name__ == "__main__":
    main()