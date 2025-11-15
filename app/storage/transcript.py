# app/storage/transcript.py

import hashlib
import json
from app.common import utils

class Transcript:
    """Manages an append-only transcript for a session."""

    def __init__(self):
        self._lines = []

    def add_entry(self, seqno, ts, ct_b64, sig_b64, fingerprint):
        """Adds a formatted entry to the transcript."""
        line = f"{seqno}|{ts}|{ct_b64}|{sig_b64}|{fingerprint}"
        self._lines.append(line)

    def get_full_transcript(self) -> str:
        """Returns the full transcript as a single newline-delimited string."""
        return "\n".join(self._lines)

    def compute_hash(self) -> str:
        """Computes the SHA-256 hash of the full transcript."""
        full_transcript_str = self.get_full_transcript()
        return utils.sha256_hex(full_transcript_str.encode('utf-8'))

    def save_to_file(self, filename="session_transcript.txt"):
        """Saves the full transcript to a local file."""
        with open(filename, "w") as f:
            f.write(self.get_full_transcript())
        print(f"Local transcript saved to {filename}")

def generate_receipt(transcript_hash, private_key, peer_name):
    """Creates and signs a session receipt."""
    signature = utils.b64e(sign.sign(private_key, transcript_hash.encode('utf-8')))
    receipt = {
        "type": "receipt",
        "peer": peer_name,
        "transcript_sha256": transcript_hash,
        "sig": signature
    }
    return receipt

def save_receipt_to_file(receipt, filename="session_receipt.json"):
    """Saves a session receipt to a local file."""
    with open(filename, "w") as f:
        json.dump(receipt, f, indent=2)
    print(f"Local receipt saved to {filename}")

# We need to import `sign` here to avoid a circular dependency if it were at the top
from app.crypto import sign