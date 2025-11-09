# client.py

import socket, os, json, threading, base64, time, hashlib
from getpass import getpass
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature
from pki_utils import (
    validate_certificate, CertificateValidationError, perform_dh_exchange_client,
    recv_exact, encrypt_aes, decrypt_aes, sign_data, verify_signature
)

# --- Configuration and Credential Loading ---
SERVER_HOST, SERVER_PORT, CERT_DIR, CLIENT_NAME = '127.0.0.1', 65432, "certs", "hasan"
CLIENT_CERT_PATH = os.path.join(CERT_DIR, f"client_{CLIENT_NAME}_certificate.pem")
CLIENT_KEY_PATH = os.path.join(CERT_DIR, f"client_{CLIENT_NAME}_private_key.pem")
CA_CERT_PATH = os.path.join(CERT_DIR, "ca_certificate.pem")
with open(CA_CERT_PATH, 'rb') as f: CA_CERT = x509.load_pem_x509_certificate(f.read())
with open(CLIENT_KEY_PATH, 'rb') as f: CLIENT_PRIVATE_KEY = serialization.load_pem_private_key(f.read(), password=None)
with open(CLIENT_CERT_PATH, 'rb') as f: CLIENT_CERT = x509.load_pem_x509_certificate(f.read())
print("Client credentials loaded.")

transcript = []

# Using a class for the listener makes managing its state (like the stop event) cleaner.
class ListenerThread(threading.Thread):
    def __init__(self, sock, chat_key, server_cert, receipt_event):
        super().__init__(daemon=True)
        self.sock = sock
        self.chat_key = chat_key
        self.server_cert = server_cert
        self.receipt_event = receipt_event
        self.stop_event = threading.Event()

    def run(self):
        server_seqno = -1
        server_cert_fingerprint = self.server_cert.fingerprint(hashes.SHA256()).hex()
        while not self.stop_event.is_set():
            try:
                self.sock.settimeout(1.0)
                msg_len_bytes = recv_exact(self.sock, 4)
                encrypted_msg = recv_exact(self.sock, int.from_bytes(msg_len_bytes, 'big'))
                decrypted_msg_bytes = decrypt_aes(self.chat_key, encrypted_msg)
                message = json.loads(decrypted_msg_bytes.decode('utf-8'))
                
                if message.get('type') == 'receipt':
                    print("\r[INFO] Received final session receipt from server.")
                    self.receipt_event.set() # Signal that we got the receipt
                    continue

                rcvd_seqno, rcvd_ts, rcvd_ct_b64, rcvd_sig_b64 = message['seqno'], message['ts'], message['ct'], message['sig']
                if rcvd_seqno <= server_seqno: raise ValueError("Replay attack!")
                server_seqno = rcvd_seqno
                
                digest = hashes.Hash(hashes.SHA256())
                digest.update(str(rcvd_seqno).encode()+str(rcvd_ts).encode()+rcvd_ct_b64.encode())
                verify_signature(self.server_cert.public_key(), base64.b64decode(rcvd_sig_b64), digest.finalize())
                
                transcript.append(f"{rcvd_seqno}|{rcvd_ts}|{rcvd_ct_b64}|{rcvd_sig_b64}|{server_cert_fingerprint}")
                plaintext = decrypt_aes(self.chat_key, base64.b64decode(rcvd_ct_b64)).decode('utf-8')
                print(f"\r[server]: {plaintext}\n> ", end="")

            except socket.timeout: continue
            except (ConnectionError, InvalidSignature): self.stop_event.set(); break
            except Exception: self.stop_event.set(); break
    
    def stop(self):
        self.stop_event.set()


def start_client():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        server_received_receipt = threading.Event() # Event to signal receipt arrival
        try:
            # --- Phases 1, 2, 3 (Connection, Keys, Login) ---
            print(f"PHASE 1: Connecting to server at {SERVER_HOST}:{SERVER_PORT}...")
            s.connect((SERVER_HOST, SERVER_PORT))
            print("[CONNECTED] Connection established.")
            
            print("\nReceiving and validating server certificate...")
            server_cert_len = int.from_bytes(recv_exact(s, 4), 'big')
            server_cert_bytes = recv_exact(s, server_cert_len)
            server_cert = x509.load_pem_x509_certificate(server_cert_bytes)
            validate_certificate(server_cert, CA_CERT, "localhost")
            
            print("Sending client certificate...")
            with open(CLIENT_CERT_PATH, 'rb') as f: client_cert_bytes = f.read()
            s.sendall(len(client_cert_bytes).to_bytes(4, 'big')); s.sendall(client_cert_bytes)
            
            print(f"\nPHASE 2: Performing DH exchange for credential channel...")
            credential_aes_key = perform_dh_exchange_client(s)
            print("Credential channel key derived successfully.")
            
            logged_in = False
            while not logged_in:
                print("\n--- Menu ---")
                choice = input("(1) Register\n(2) Login\n(q) Quit\n> ").lower().strip()
                message_to_send = None
                if choice == '1':
                    message_to_send = {"type": "register", "email": input("Email: "), "username": input("Username: "), "pwd": getpass("Password: ")}
                elif choice == '2':
                    message_to_send = {"type": "login", "email": input("Email: "), "pwd": getpass("Password: ")}
                elif choice == 'q': return
                else: continue
                
                print("\nPHASE 3: Sending encrypted credentials...")
                encrypted_payload = encrypt_aes(credential_aes_key, json.dumps(message_to_send).encode())
                s.sendall(len(encrypted_payload).to_bytes(4, 'big')); s.sendall(encrypted_payload)
                
                encrypted_response = recv_exact(s, int.from_bytes(recv_exact(s, 4), 'big'))
                response_data = json.loads(decrypt_aes(credential_aes_key, encrypted_response).decode())
                
                if response_data.get('status') == 'success':
                    print(f"[SUCCESS] Server response: {response_data.get('message')}")
                    if choice == '2': logged_in = True
                else:
                    print(f"[ERROR] Server response: {response_data.get('message')}")
                    if choice == '1': return
            
            if logged_in:
                # --- PHASE 4: Main Chat Session ---
                print("\nPHASE 4: Performing DH exchange for chat session...")
                chat_session_key = perform_dh_exchange_client(s)
                print("Chat session established. Type 'quit' to exit.")
                
                listener = ListenerThread(s, chat_session_key, server_cert, server_received_receipt)
                listener.start()
                
                seqno, client_cert_fingerprint = 0, CLIENT_CERT.fingerprint(hashes.SHA256()).hex()
                while True:
                    user_input = input("> ")
                    if listener.stop_event.is_set() or user_input.lower() == 'quit': break
                    
                    ct = encrypt_aes(chat_session_key, user_input.encode())
                    ct_b64 = base64.b64encode(ct).decode()
                    ts = int(time.time() * 1000)
                    
                    digest = hashes.Hash(hashes.SHA256())
                    digest.update(str(seqno).encode() + str(ts).encode() + ct_b64.encode())
                    signature = sign_data(CLIENT_PRIVATE_KEY, digest.finalize())
                    sig_b64 = base64.b64encode(signature).decode()
                    
                    transcript.append(f"{seqno}|{ts}|{ct_b64}|{sig_b64}|{client_cert_fingerprint}")
                    chat_message = {"type": "msg", "seqno": seqno, "ts": ts, "ct": ct_b64, "sig": sig_b64}
                    encrypted_msg = encrypt_aes(chat_session_key, json.dumps(chat_message).encode())
                    s.sendall(len(encrypted_msg).to_bytes(4, 'big')); s.sendall(encrypted_msg)
                    seqno += 1
                
                # --- PHASE 5: Session Closure and Receipt ---
                print("\nPHASE 5: Ending session. Generating session receipt...")
                listener.stop()
                
                full_transcript = "\n".join(transcript)
                transcript_hash = hashlib.sha256(full_transcript.encode()).hexdigest()
                signature = sign_data(CLIENT_PRIVATE_KEY, transcript_hash.encode())
                
                receipt = {"type": "receipt", "peer": "client", "transcript_sha256": transcript_hash, "sig": base64.b64encode(signature).decode()}
                encrypted_receipt = encrypt_aes(chat_session_key, json.dumps(receipt).encode())
                s.sendall(len(encrypted_receipt).to_bytes(4, 'big')); s.sendall(encrypted_receipt)
                print("Session receipt sent to server.")
                
                print("Waiting for server's final receipt...")
                receipt_received = server_received_receipt.wait(timeout=5.0)
                
                if receipt_received:
                    print("Final server receipt acknowledged.")
                else:
                    print("[WARNING] Did not receive final receipt from server before timeout.")
                
                listener.join()
                with open("session_transcript.txt", "w") as f: f.write(full_transcript)
                with open("session_receipt_client.json", "w") as f: json.dump(receipt, f, indent=2)
                print("Local transcript and receipt saved.")

        except Exception as e:
            print(f"[FATAL-ERROR] An unexpected error occurred: {e}")
        finally:
            print("[DISCONNECTED] Closing connection.")

if __name__ == "__main__":
    start_client()