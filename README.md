<div align="center">

<img width="100%" src="https://capsule-render.vercel.app/api?type=waving&amp;color=0%3A232526%2C100%3A414345&amp;height=200&amp;section=header&amp;fontColor=ffffff&amp;animation=fadeIn&amp;text=Secure%20Chat&amp;fontSize=42&amp;fontAlignY=36&amp;desc=End-to-end%20encrypted%20messaging%2C%20built%20from%20the%20protocol%20up&amp;descSize=17&amp;descAlignY=58" alt="Secure Chat"/>

<img src="https://img.shields.io/badge/PKI-own%20CA%20%C2%B7%20X.509-2ea44f?style=for-the-badge" alt="PKI: own CA · X.509"/> <img src="https://img.shields.io/badge/Forward%20secrecy-DH-1f6feb?style=for-the-badge" alt="Forward secrecy: DH"/> <img src="https://img.shields.io/badge/Messages-signed%20%C2%B7%20AES-8957e5?style=for-the-badge" alt="Messages: signed · AES"/>

<img src="https://img.shields.io/badge/Python-3776AB?style=flat-square&amp;logo=python&amp;logoColor=white" alt="Python"/> <img src="https://img.shields.io/badge/Cryptography-2C3E50?style=flat-square" alt="Cryptography"/> <img src="https://img.shields.io/badge/MySQL-4479A1?style=flat-square&amp;logo=mysql&amp;logoColor=white" alt="MySQL"/>

</div>

---
A secure, end-to-end encrypted client-server chat system built from the protocol up: its own certificate authority, mutual X.509 authentication, forward secrecy, and signed, replay-protected messages. Built for the Information Security course at FAST-NUCES.

The system is designed from the ground up to achieve Confidentiality, Integrity, Authenticity, and Non-Repudiation (CIANR) for all communications.

---

## ✨ Features Implemented

The protocol is implemented in four distinct phases, ensuring a robust security posture at every stage of communication:

- **Phase 1: Control Plane (Authentication & Negotiation)**

  - **PKI & Mutual Authentication:** Establishes trust using a custom-built Certificate Authority (CA). Both client and server present X.509 certificates and perform mutual validation of the signature chain, expiry date, and Common Name.
  - **Secure Credential Handling:** Transmits user registration and login credentials over a temporary, encrypted channel established with an initial Diffie-Hellman (DH) key exchange. Passwords are never sent in plaintext.
  - **Secure Storage:** User credentials are not stored in plaintext. Passwords are run through a salted SHA-256 hash before being stored in the MySQL database.

- **Phase 2: Key Agreement (Forward Secrecy)**

  - **Forward Secrecy:** After a successful login, a second, completely new Diffie-Hellman exchange is performed to generate a unique, ephemeral session key for the chat itself. This ensures that even if long-term keys were compromised, past chat sessions remain confidential.

- **Phase 3: Data Plane (Encrypted & Signed Messaging)**

  - **Confidentiality:** All chat messages are encrypted using AES-128 in CBC mode with PKCS#7 padding.
  - **Integrity, Authenticity & Per-Message Non-Repudiation:** Every single message is digitally signed with the sender's RSA private key. The signature is computed over a SHA-256 digest of the message metadata (sequence number, timestamp) and its ciphertext.
  - **Replay Protection:** Messages are tagged with a strictly increasing sequence number, and the server will reject any message with an old or repeated sequence number.

- **Phase 4: Tear Down (Session Non-Repudiation)**
  - **Verifiable Session Transcript:** Both client and server maintain an append-only transcript of all message metadata exchanged during the session.
  - **Signed Session Receipt:** At the end of the session, both parties compute a SHA-256 hash of the entire transcript and sign it with their private key, creating a `SessionReceipt`. These receipts are exchanged, providing irrefutable, cryptographic proof of the conversation's authenticity and integrity.

---

## 🚀 Setup and Configuration

### 1. Prerequisites

- Python 3.8+
- MySQL Server
- The following Python libraries: `cryptography`, `mysql-connector-python`, `pyyaml`

### 2. Installation

Clone the repository and install the required Python packages.

```bash
# Clone the repository
git clone https://github.com/Hasan-Waqar/securechat-skeleton.git
cd securechat-skeleton

# Install required Python packages from the requirements file
pip install -r requirements.txt
```

### 3. Database Setup

1.  Ensure your MySQL server is running.
2.  Connect to your local MySQL instance (e.g., via MySQL Workbench or the command line).
3.  Execute the commands in the `schema.sql` file to create the `secure_chat` database and the `users` table.

### 4. Configuration

1.  In the project's root directory, there is a file named `config.yaml`.
2.  Open `config.yaml` and enter your MySQL database credentials (host, user, password).

### 5. Generate Certificates

All cryptographic identities must be generated before running the application. Run the following scripts in order from the project's root directory:

```bash
# 1. Create the root Certificate Authority (CA)
python scripts/gen_ca.py

# 2. Create the server's certificate (for 'localhost')
python scripts/gen_cert.py server localhost

# 3. Create a certificate for the client user (e.g., 'hasan')
python scripts/gen_cert.py client hasan
```

---

## ▶️ Execution Steps

The application must be run as a module from the project's **root directory** to ensure the Python imports work correctly.

### 1. Start the Server

Open a terminal in the project's root directory and run:

```bash
python -m app.server
```

The server will start and display `[LISTENING] Server is listening...`.

### 2. Run the Client

Open a **second, separate terminal** in the project's root directory and run:

```bash
python -m app.client
```

### 3. Using the Application

- The client terminal will present a menu to either **(1) Register** or **(2) Login**.
- You must first register a new user.
- After a successful login, you will enter the chat mode.
- Type any message and press Enter to send.
- To end the session, type `quit` and press Enter. This will trigger the final session receipt exchange.

---

## 📨 Sample Input/Output Formats

### Client Execution Flow

```
Client credentials loaded.
PHASE 1: Connecting to server at 127.0.0.1:65432...
[CONNECTED] Connection established.

Receiving and validating server certificate...
Certificate for 'localhost' validated successfully.
Sending client certificate...

PHASE 2: Performing DH exchange for credential channel...
Credential channel key derived successfully.

--- Menu ---
(1) Register
(2) Login
(q) Quit
> 2
Email: hasan@gmail.com
Password:

PHASE 3: Sending encrypted credentials...
[SUCCESS] Server response: Login successful.

PHASE 4: Performing DH exchange for chat session...
Chat session established. Type 'quit' to exit.
> hello there
[server]: Server received: hello there
> this is a test
[server]: Server received: this is a test
> quit

PHASE 5: Ending session. Generating session receipt...
Session receipt sent. Waiting for server acknowledgement...
[INFO] Received final session receipt from server.
Final server receipt acknowledged.
Local transcript and receipt saved.
[DISCONNECTED] Closing connection.
```

### Server Execution Flow

```
Server credentials loaded.
[LISTENING] Server is listening on 127.0.0.1:65432
[NEW CONNECTION] ('127.0.0.1', 51342) connected.
[('127.0.0.1', 51342)] PHASE 1: Certificate Exchange...
Certificate for 'hasan' validated successfully.

[('127.0.0.1', 51342)] PHASE 2: Credential Key Exchange...
[('127.0.0.1', 51342)] Credential channel key derived.

[('127.0.0.1', 51342)] PHASE 3: Waiting for Credentials...
[('127.0.0.1', 51342)] User 'hasan' successfully logged in.
[('127.0.0.1', 51342)] Sent credential response.

[('127.0.0.1', 51342)] PHASE 4: Chat Key Exchange for 'hasan'...
[('127.0.0.1', 51342)] Chat session key established.
[('127.0.0.1', 51342)] Entering chat loop for user 'hasan'.
[('127.0.0.1', 51342)] Signature verified for client seqno 0.
[hasan]: hello there
[('127.0.0.1', 51342)] Signature verified for client seqno 1.
[hasan]: this is a test
[('127.0.0.1', 51342)] Received session receipt from client.
[('127.0.0.1', 51342)] [SUCCESS] Client session receipt is valid.
[('127.0.0.1', 51342)] Generating and sending server's session receipt...
[('127.0.0.1', 51342)] Server receipt sent.

[('127.0.0.1', 51342)] Final server transcript has 4 messages.
[CONNECTION CLOSED] ('127.0.0.1', 51342) disconnected.
```

---

<div align="center">

<img width="100%" src="https://capsule-render.vercel.app/api?type=waving&amp;color=0%3A232526%2C100%3A414345&amp;height=110&amp;section=footer&amp;fontColor=ffffff&amp;animation=fadeIn" alt="footer"/>

</div>
