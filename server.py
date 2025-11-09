# server.py (Final Version with Full Verbose Logging)

import socket, os, json, threading, base64, time, hashlib
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature
from pki_utils import (
    validate_certificate, CertificateValidationError, perform_dh_exchange_server,
    recv_exact, encrypt_aes, decrypt_aes, sign_data, verify_signature
)
import database as db

# --- Configuration and Credential Loading ---
HOST, PORT, CERT_DIR = '127.0.0.1', 65432, "certs"
SERVER_CERT_PATH = os.path.join(CERT_DIR, "server_localhost_certificate.pem")
SERVER_KEY_PATH = os.path.join(CERT_DIR, "server_localhost_private_key.pem")
CA_CERT_PATH = os.path.join(CERT_DIR, "ca_certificate.pem")
with open(CA_CERT_PATH, 'rb') as f: CA_CERT = x509.load_pem_x509_certificate(f.read())
with open(SERVER_KEY_PATH, 'rb') as f: SERVER_PRIVATE_KEY = serialization.load_pem_private_key(f.read(), password=None)
with open(SERVER_CERT_PATH, 'rb') as f: SERVER_CERT = x509.load_pem_x509_certificate(f.read())
print("Credentials loaded.")

def chat_loop(conn, addr, username, chat_key, client_cert, transcript):
    print(f"[{addr}] Entering chat loop for user '{username}'.")
    server_seqno, client_seqno = 0, -1
    client_cert_fingerprint = client_cert.fingerprint(hashes.SHA256()).hex()
    server_cert_fingerprint = SERVER_CERT.fingerprint(hashes.SHA256()).hex()

    try:
        while True:
            msg_len_bytes = recv_exact(conn, 4)
            if not msg_len_bytes: break
            encrypted_msg = recv_exact(conn, int.from_bytes(msg_len_bytes, 'big'))
            decrypted_msg_bytes = decrypt_aes(chat_key, encrypted_msg)
            message = json.loads(decrypted_msg_bytes.decode('utf-8'))
            
            if message.get('type') == 'receipt':
                print(f"[{addr}] Received session receipt from client.")
                transcript_hash = message['transcript_sha256']
                signature = base64.b64decode(message['sig'])
                verify_signature(client_cert.public_key(), signature, transcript_hash.encode())
                print(f"[{addr}] [SUCCESS] Client session receipt is valid.")

                print(f"[{addr}] Generating and sending server's session receipt...")
                full_transcript = "\n".join(transcript)
                server_transcript_hash = hashlib.sha256(full_transcript.encode()).hexdigest()
                
                # The server's hash should match the client's if the transcript is identical
                if server_transcript_hash != transcript_hash:
                    print(f"[{addr}] [CRITICAL] Transcript hash mismatch! Server: {server_transcript_hash}, Client: {transcript_hash}")
                
                signature = sign_data(SERVER_PRIVATE_KEY, server_transcript_hash.encode())
                receipt = {
                    "type": "receipt",
                    "peer": "server",
                    "transcript_sha256": server_transcript_hash,
                    "sig": base64.b64encode(signature).decode()
                }
                encrypted_receipt = encrypt_aes(chat_key, json.dumps(receipt).encode())
                conn.sendall(len(encrypted_receipt).to_bytes(4, 'big')); conn.sendall(encrypted_receipt)
                print(f"[{addr}] Server receipt sent.")
                # --- OPTIONAL: Save server's transcript and receipt locally ---
                # Use a unique filename to avoid overwriting from other client sessions
                timestamp = time.strftime("%Y%m%d-%H%M%S")
                transcript_filename = f"server_transcript_{username}_{timestamp}.txt"
                receipt_filename = f"server_receipt_{username}_{timestamp}.json"

                with open(transcript_filename, "w") as f:
                    f.write(full_transcript)
                with open(receipt_filename, "w") as f:
                    json.dump(receipt, f, indent=2)

                print(f"[{addr}] Server-side transcript and receipt saved locally.")
                # --- END OPTIONAL SECTION ---
                break

            rcvd_seqno, rcvd_ts, rcvd_ct_b64, rcvd_sig_b64 = message['seqno'], message['ts'], message['ct'], message['sig']
            if rcvd_seqno <= client_seqno: raise ValueError(f"Replay attack detected! Seqno {rcvd_seqno} <= {client_seqno}")
            client_seqno = rcvd_seqno
            
            digest = hashes.Hash(hashes.SHA256())
            digest.update(str(rcvd_seqno).encode()+str(rcvd_ts).encode()+rcvd_ct_b64.encode())
            verify_signature(client_cert.public_key(), base64.b64decode(rcvd_sig_b64), digest.finalize())
            print(f"[{addr}] Signature verified for client seqno {rcvd_seqno}.")
            
            transcript.append(f"{rcvd_seqno}|{rcvd_ts}|{rcvd_ct_b64}|{rcvd_sig_b64}|{client_cert_fingerprint}")
            plaintext = decrypt_aes(chat_key, base64.b64decode(rcvd_ct_b64)).decode()
            print(f"[{username}]: {plaintext}")
            
            response_text = f"Server received: {plaintext}"
            response_ct = encrypt_aes(chat_key, response_text.encode())
            response_ct_b64 = base64.b64encode(response_ct).decode()
            ts = int(time.time() * 1000)
            
            digest = hashes.Hash(hashes.SHA256())
            digest.update(str(server_seqno).encode()+str(ts).encode()+response_ct_b64.encode())
            signature = sign_data(SERVER_PRIVATE_KEY, digest.finalize())
            sig_b64 = base64.b64encode(signature).decode()
            
            transcript.append(f"{server_seqno}|{ts}|{response_ct_b64}|{sig_b64}|{server_cert_fingerprint}")
            response_msg = {"type": "msg", "seqno": server_seqno, "ts": ts, "ct": response_ct_b64, "sig": sig_b64}
            encrypted_response = encrypt_aes(chat_key, json.dumps(response_msg).encode())
            conn.sendall(len(encrypted_response).to_bytes(4, 'big')); conn.sendall(encrypted_response)
            server_seqno += 1
    except Exception as e: print(f"[{addr}] Error in chat loop for '{username}': {e}")

def handle_client(conn, addr):
    print(f"[NEW CONNECTION] {addr} connected.")
    logged_in_user, client_cert = None, None
    transcript = []
    try:
        # Phase 1: Certificate Exchange
        print(f"[{addr}] PHASE 1: Starting Control Plane: Certificate Exchange...")
        with open(SERVER_CERT_PATH, 'rb') as f: server_cert_bytes = f.read()
        conn.sendall(len(server_cert_bytes).to_bytes(4, 'big')); conn.sendall(server_cert_bytes)
        print(f"[{addr}] Sent server certificate.")
        client_cert_len = int.from_bytes(recv_exact(conn, 4), 'big')
        client_cert_bytes = recv_exact(conn, client_cert_len)
        client_cert = x509.load_pem_x509_certificate(client_cert_bytes)
        print(f"[{addr}] Received client certificate.")
        validate_certificate(client_cert, CA_CERT, "hasan")

        # Phase 2: Credential Key Exchange
        print(f"\n[{addr}] PHASE 2: Starting temporary DH key exchange for credentials...")
        credential_aes_key = perform_dh_exchange_server(conn)
        print(f"[{addr}] Credential channel key derived successfully.")
        
        # Phase 3: Login/Register
        print(f"\n[{addr}] PHASE 3: Waiting for encrypted credentials...")
        encrypted_data = recv_exact(conn, int.from_bytes(recv_exact(conn, 4), 'big'))
        print(f"[{addr}] Received {len(encrypted_data)} bytes of encrypted credentials.")
        message = json.loads(decrypt_aes(credential_aes_key, encrypted_data).decode())
        
        response = {}
        if message['type'] == 'register':
            print(f"[{addr}] Handling registration for '{message['username']}'.")
            response = db.register_user(message['email'], message['username'], message['pwd'])
        elif message['type'] == 'login':
            print(f"[{addr}] Handling login for '{message['email']}'.")
            response = db.verify_user(message['email'], message['pwd'])
            if response['status'] == 'success':
                logged_in_user = response['username']
                print(f"[{addr}] User '{logged_in_user}' successfully logged in.")
        else:
            response = {"status": "error", "message": "Invalid message type."}
            
        encrypted_response = encrypt_aes(credential_aes_key, json.dumps(response).encode())
        conn.sendall(len(encrypted_response).to_bytes(4, 'big')); conn.sendall(encrypted_response)
        print(f"[{addr}] Sent credential response.")
        
        # Phase 4: Main Chat Session
        if logged_in_user:
            print(f"\n[{addr}] PHASE 4: Establishing chat session key for '{logged_in_user}'...")
            chat_session_key = perform_dh_exchange_server(conn)
            print(f"[{addr}] Chat session key established.")
            chat_loop(conn, addr, logged_in_user, chat_session_key, client_cert, transcript)

    except Exception as e:
        print(f"[ERROR] An unexpected error occurred with {addr}: {e}")
    finally:
        print(f"\n[{addr}] Final Transcript for '{logged_in_user}': {len(transcript)} messages recorded.")
        print(f"[CONNECTION CLOSED] {addr} disconnected.")
        conn.close()

def start_server():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, PORT)); s.listen()
        print(f"[LISTENING] Server is listening on {HOST}:{PORT}")
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()

if __name__ == "__main__":
    print("[STARTING] Server is starting up...")
    start_server()