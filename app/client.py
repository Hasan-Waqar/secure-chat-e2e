# app/client.py
import socket, os, json, threading, hashlib
from getpass import getpass
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature

from app.common import protocol, utils
from app.crypto import pki, dh, aes, sign

# --- Path and Credential Loading ---
CLIENT_CERT_PATH = os.path.join(protocol.CERT_DIR, f"client_{protocol.CLIENT_NAME}_certificate.pem")
CLIENT_KEY_PATH = os.path.join(protocol.CERT_DIR, f"client_{protocol.CLIENT_NAME}_private_key.pem")
CA_CERT_PATH = os.path.join(protocol.CERT_DIR, "ca_certificate.pem")
with open(CA_CERT_PATH, 'rb') as f: CA_CERT = x509.load_pem_x509_certificate(f.read())
with open(CLIENT_KEY_PATH, 'rb') as f: CLIENT_PRIVATE_KEY = serialization.load_pem_private_key(f.read(), password=None)
with open(CLIENT_CERT_PATH, 'rb') as f: CLIENT_CERT = x509.load_pem_x509_certificate(f.read())
print("Client credentials loaded.")

transcript = []

class ListenerThread(threading.Thread):
    def __init__(self, sock, chat_key, server_cert, receipt_event):
        super().__init__(daemon=True)
        self.sock, self.chat_key, self.server_cert, self.receipt_event = sock, chat_key, server_cert, receipt_event
        self.stop_event = threading.Event()
    def run(self):
        server_seqno = -1
        server_cert_fingerprint = self.server_cert.fingerprint(hashes.SHA256()).hex()
        while not self.stop_event.is_set():
            try:
                self.sock.settimeout(1.0)
                encrypted_msg = utils.recv_exact(self.sock, int.from_bytes(utils.recv_exact(self.sock, 4), 'big'))
                message = json.loads(aes.decrypt(self.chat_key, encrypted_msg).decode())
                if message.get('type') == 'receipt':
                    print("\r[INFO] Received final session receipt from server.")
                    self.receipt_event.set()
                    continue
                rcvd_seqno, rcvd_ts, rcvd_ct_b64, rcvd_sig_b64 = message['seqno'], message['ts'], message['ct'], message['sig']
                if rcvd_seqno <= server_seqno: raise ValueError("Replay attack!")
                server_seqno = rcvd_seqno
                digest_data = str(rcvd_seqno).encode()+str(rcvd_ts).encode()+rcvd_ct_b64.encode()
                sign.verify(self.server_cert.public_key(), utils.b64d(rcvd_sig_b64), hashlib.sha256(digest_data).digest())
                transcript.append(f"{rcvd_seqno}|{rcvd_ts}|{rcvd_ct_b64}|{rcvd_sig_b64}|{server_cert_fingerprint}")
                plaintext = aes.decrypt(self.chat_key, utils.b64d(rcvd_ct_b64)).decode()
                print(f"\r[server]: {plaintext}\n> ", end="")
            except socket.timeout: continue
            except (ConnectionError, InvalidSignature): self.stop_event.set(); break
            except Exception: self.stop_event.set(); break
    def stop(self): self.stop_event.set()

def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        server_received_receipt = threading.Event()
        try:
            print(f"PHASE 1: Connecting to server at {protocol.HOST}:{protocol.PORT}...")
            s.connect((protocol.HOST, protocol.PORT))
            server_cert = x509.load_pem_x509_certificate(utils.recv_exact(s, int.from_bytes(utils.recv_exact(s, 4), 'big')))
            pki.validate_certificate(server_cert, CA_CERT, "localhost")
            with open(CLIENT_CERT_PATH, 'rb') as f: client_cert_bytes = f.read()
            s.sendall(len(client_cert_bytes).to_bytes(4, 'big')); s.sendall(client_cert_bytes)
            
            print(f"\nPHASE 2: Credential Key Exchange...")
            credential_aes_key = dh.exchange_client(s)
            
            logged_in = False
            while not logged_in:
                choice = input("\n(1) Register\n(2) Login\n(q) Quit\n> ").lower().strip()
                if choice in ('1', '2'):
                    email, password = input("Email: "), getpass("Password: ")
                    msg_type = "register" if choice == '1' else "login"
                    username = input("Username: ") if choice == '1' else None
                    message_to_send = {"type": msg_type, "email": email, "pwd": password, "username": username}
                    encrypted_payload = aes.encrypt(credential_aes_key, json.dumps(message_to_send).encode())
                    s.sendall(len(encrypted_payload).to_bytes(4, 'big')); s.sendall(encrypted_payload)
                    response_data = json.loads(aes.decrypt(credential_aes_key, utils.recv_exact(s, int.from_bytes(utils.recv_exact(s, 4), 'big'))).decode())
                    print(f"[{response_data.get('status').upper()}] {response_data.get('message')}")
                    if response_data.get('status') == 'success' and choice == '2': logged_in = True
                elif choice == 'q': return

            if logged_in:
                print("\nPHASE 4: Chat Key Exchange...")
                chat_session_key = dh.exchange_client(s)
                print("Chat session established. Type 'quit' to exit.")
                listener = ListenerThread(s, chat_session_key, server_cert, server_received_receipt)
                listener.start()
                
                seqno, client_cert_fingerprint = 0, CLIENT_CERT.fingerprint(hashes.SHA256()).hex()
                while True:
                    user_input = input("> ")
                    if listener.stop_event.is_set() or user_input.lower() == 'quit': break
                    
                    ct_b64 = utils.b64e(aes.encrypt(chat_session_key, user_input.encode()))
                    ts = utils.now_ms()
                    digest_data = str(seqno).encode() + str(ts).encode() + ct_b64.encode()
                    signature = sign.sign(CLIENT_PRIVATE_KEY, hashlib.sha256(digest_data).digest())
                    
                    transcript.append(f"{seqno}|{ts}|{ct_b64}|{utils.b64e(signature)}|{client_cert_fingerprint}")
                    chat_message = {"type": "msg", "seqno": seqno, "ts": ts, "ct": ct_b64, "sig": utils.b64e(signature)}
                    encrypted_msg = aes.encrypt(chat_session_key, json.dumps(chat_message).encode())
                    
                    # --- START REPLAY SIMULATION ---
                    # Send the message normally
                    print(f"[SIMULATION] Sending message with seqno {seqno}...")
                    s.sendall(len(encrypted_msg).to_bytes(4, 'big')); s.sendall(encrypted_msg)
                    
                    # Immediately send the EXACT SAME message again
                    print(f"[SIMULATION] REPLAYING message with seqno {seqno}...")
                    s.sendall(len(encrypted_msg).to_bytes(4, 'big')); s.sendall(encrypted_msg)
                    # --- END REPLAY SIMULATION ---
                    seqno += 1
                
                print("\nPHASE 5: Ending session...")
                listener.stop()
                
                full_transcript = "\n".join(transcript)
                transcript_hash = hashlib.sha256(full_transcript.encode()).hexdigest()
                signature = sign.sign(CLIENT_PRIVATE_KEY, transcript_hash.encode())
                
                receipt = {"type": "receipt", "peer": "client", "transcript_sha256": transcript_hash, "sig": utils.b64e(signature)}
                encrypted_receipt = aes.encrypt(chat_session_key, json.dumps(receipt).encode())
                s.sendall(len(encrypted_receipt).to_bytes(4, 'big')); s.sendall(encrypted_receipt)
                print("Session receipt sent. Waiting for server acknowledgement...")
                
                if server_received_receipt.wait(timeout=5.0): print("Final server receipt acknowledged.")
                else: print("[WARNING] Did not receive final receipt from server.")
                
                listener.join()
                with open("session_transcript.txt", "w") as f: f.write(full_transcript)
                with open("session_receipt_client.json", "w") as f: json.dump(receipt, f, indent=2)
                print("Local transcript and receipt saved.")
        except Exception as e: print(f"[FATAL-ERROR] An unexpected error occurred: {e}")
        finally: print("[DISCONNECTED] Closing connection.")

if __name__ == "__main__":
    main()