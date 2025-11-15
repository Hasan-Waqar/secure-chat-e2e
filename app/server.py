# app/server.py
import socket, os, json, threading, hashlib
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature

from app.common import protocol, utils
from app.crypto import pki, dh, aes, sign
from app.storage import db as db

# --- Path and Credential Loading ---
SERVER_CERT_PATH = os.path.join(protocol.CERT_DIR, "server_localhost_certificate.pem")
SERVER_KEY_PATH = os.path.join(protocol.CERT_DIR, "server_localhost_private_key.pem")
CA_CERT_PATH = os.path.join(protocol.CERT_DIR, "ca_certificate.pem")
with open(CA_CERT_PATH, 'rb') as f: CA_CERT = x509.load_pem_x509_certificate(f.read())
with open(SERVER_KEY_PATH, 'rb') as f: SERVER_PRIVATE_KEY = serialization.load_pem_private_key(f.read(), password=None)
with open(SERVER_CERT_PATH, 'rb') as f: SERVER_CERT = x509.load_pem_x509_certificate(f.read())
print("Server credentials loaded.")

def chat_loop(conn, addr, username, chat_key, client_cert, transcript):
    print(f"[{addr}] Entering chat loop for user '{username}'.")
    server_seqno, client_seqno = 0, -1
    client_cert_fingerprint = client_cert.fingerprint(hashes.SHA256()).hex()
    server_cert_fingerprint = SERVER_CERT.fingerprint(hashes.SHA256()).hex()

    try:
        while True:
            msg_len = int.from_bytes(utils.recv_exact(conn, 4), 'big')
            encrypted_msg = utils.recv_exact(conn, msg_len)
            message = json.loads(aes.decrypt(chat_key, encrypted_msg).decode())

            if message.get('type') == 'msg':
                original_sig = message['sig']
                # Flip the first character of the Base64 signature string
                tampered_char = 'A' if original_sig[0] != 'A' else 'B'
                message['sig'] = tampered_char + original_sig[1:]
                print(f"[{addr}] [SIMULATION] Original sig starts with: {original_sig[:10]}")
                print(f"[{addr}] [SIMULATION] Tampered sig starts with: {message['sig'][:10]}")
                
            if message.get('type') == 'receipt':
                print(f"[{addr}] Received session receipt from client.")
                sign.verify(client_cert.public_key(), utils.b64d(message['sig']), message['transcript_sha256'].encode())
                print(f"[{addr}] [SUCCESS] Client session receipt is valid.")
                
                print(f"[{addr}] Generating and sending server's session receipt...")
                full_transcript = "\n".join(transcript)
                server_transcript_hash = hashlib.sha256(full_transcript.encode()).hexdigest()
                signature = sign.sign(SERVER_PRIVATE_KEY, server_transcript_hash.encode())
                
                receipt = {"type": "receipt", "peer": "server", "transcript_sha256": server_transcript_hash, "sig": utils.b64e(signature)}
                encrypted_receipt = aes.encrypt(chat_key, json.dumps(receipt).encode())
                conn.sendall(len(encrypted_receipt).to_bytes(4, 'big')); conn.sendall(encrypted_receipt)
                print(f"[{addr}] Server receipt sent.")
                break

            rcvd_seqno, rcvd_ts, rcvd_ct_b64, rcvd_sig_b64 = message['seqno'], message['ts'], message['ct'], message['sig']
            if rcvd_seqno <= client_seqno: raise ValueError(f"Replay attack!")
            client_seqno = rcvd_seqno
            
            digest_data = str(rcvd_seqno).encode() + str(rcvd_ts).encode() + rcvd_ct_b64.encode()
            sign.verify(client_cert.public_key(), utils.b64d(rcvd_sig_b64), hashlib.sha256(digest_data).digest())
            print(f"[{addr}] Signature verified for client seqno {rcvd_seqno}.")
            
            transcript.append(f"{rcvd_seqno}|{rcvd_ts}|{rcvd_ct_b64}|{rcvd_sig_b64}|{client_cert_fingerprint}")
            plaintext = aes.decrypt(chat_key, utils.b64d(rcvd_ct_b64)).decode()
            print(f"[{username}]: {plaintext}")
            
            response_text = f"Server received: {plaintext}"
            response_ct_b64 = utils.b64e(aes.encrypt(chat_key, response_text.encode()))
            ts = utils.now_ms()
            
            digest_data = str(server_seqno).encode() + str(ts).encode() + response_ct_b64.encode()
            signature = sign.sign(SERVER_PRIVATE_KEY, hashlib.sha256(digest_data).digest())
            
            transcript.append(f"{server_seqno}|{ts}|{response_ct_b64}|{utils.b64e(signature)}|{server_cert_fingerprint}")
            response_msg = {"type": "msg", "seqno": server_seqno, "ts": ts, "ct": response_ct_b64, "sig": utils.b64e(signature)}
            encrypted_response = aes.encrypt(chat_key, json.dumps(response_msg).encode())
            conn.sendall(len(encrypted_response).to_bytes(4, 'big')); conn.sendall(encrypted_response)
            server_seqno += 1
    except Exception as e: print(f"[{addr}] Error in chat loop for '{username}': {e}")

def handle_client(conn, addr):
    print(f"[NEW CONNECTION] {addr} connected.")
    logged_in_user, client_cert, transcript = None, None, []
    try:
        print(f"[{addr}] PHASE 1: Certificate Exchange...")
        with open(SERVER_CERT_PATH, 'rb') as f: server_cert_bytes = f.read()
        conn.sendall(len(server_cert_bytes).to_bytes(4, 'big')); conn.sendall(server_cert_bytes)
        client_cert_bytes = utils.recv_exact(conn, int.from_bytes(utils.recv_exact(conn, 4), 'big'))
        client_cert = x509.load_pem_x509_certificate(client_cert_bytes)
        pki.validate_certificate(client_cert, CA_CERT, protocol.CLIENT_NAME)
        
        print(f"\n[{addr}] PHASE 2: Credential Key Exchange...")
        credential_aes_key = dh.exchange_server(conn)
        
        print(f"\n[{addr}] PHASE 3: Waiting for Credentials...")
        encrypted_data = utils.recv_exact(conn, int.from_bytes(utils.recv_exact(conn, 4), 'big'))
        message = json.loads(aes.decrypt(credential_aes_key, encrypted_data).decode())
        
        if message['type'] == 'register':
            response = db.register_user(message['email'], message['username'], message['pwd'])
        elif message['type'] == 'login':
            response = db.verify_user(message['email'], message['pwd'])
            if response['status'] == 'success': logged_in_user = response['username']
        else: response = {"status": "error", "message": "Invalid message type."}
        
        encrypted_response = aes.encrypt(credential_aes_key, json.dumps(response).encode())
        conn.sendall(len(encrypted_response).to_bytes(4, 'big')); conn.sendall(encrypted_response)
        
        if logged_in_user:
            print(f"\n[{addr}] PHASE 4: Chat Key Exchange for '{logged_in_user}'...")
            chat_session_key = dh.exchange_server(conn)
            chat_loop(conn, addr, logged_in_user, chat_session_key, client_cert, transcript)

    except Exception as e: print(f"[ERROR] An unexpected error occurred with {addr}: {e}")
    finally:
        print(f"\n[{addr}] Final Transcript for '{logged_in_user}': {len(transcript)} messages recorded.")
        print(f"[CONNECTION CLOSED] {addr} disconnected.")
        conn.close()

def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((protocol.HOST, protocol.PORT)); s.listen()
        print(f"[LISTENING] Server is listening on {protocol.HOST}:{protocol.PORT}")
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()

if __name__ == "__main__":
    main()