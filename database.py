# database.py
import mysql.connector
import yaml
import hashlib
import os

# Load database configuration
with open('config.yaml', 'r') as f:
    config = yaml.safe_load(f)['database']

def get_db_connection():
    """Establishes a connection to the database."""
    return mysql.connector.connect(**config)

def register_user(email, username, password):
    """Registers a new user by storing a salted hash of their password."""
    salt = os.urandom(16)
    # pwd_hash = hex(SHA256(salt || password))
    hasher = hashlib.sha256()
    hasher.update(salt)
    hasher.update(password.encode('utf-8'))
    pwd_hash = hasher.hexdigest()

    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO users (email, username, salt, pwd_hash) VALUES (%s, %s, %s, %s)",
            (email, username, salt, pwd_hash)
        )
        conn.commit()
        return {"status": "success", "message": "User registered successfully."}
    except mysql.connector.Error as err:
        if err.errno == 1062: # Duplicate entry
            return {"status": "error", "message": "Email or username already exists."}
        return {"status": "error", "message": str(err)}
    finally:
        cursor.close()
        conn.close()

# database.py (add this function)
import hmac # hmac.compare_digest is used for constant-time comparison

def verify_user(email, password):
    """Verifies a user's password against the stored salted hash."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True) # dictionary=True makes results easier to use
    try:
        cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
        user = cursor.fetchone()

        if not user:
            return {"status": "error", "message": "Invalid email or password."}

        # Re-compute the hash using the stored salt and the provided password
        stored_salt = user['salt']
        stored_hash = user['pwd_hash']

        hasher = hashlib.sha256()
        hasher.update(stored_salt)
        hasher.update(password.encode('utf-8'))
        computed_hash = hasher.hexdigest()

        # Securely compare the computed hash with the stored hash
        # hmac.compare_digest prevents timing attacks
        if hmac.compare_digest(computed_hash, stored_hash):
            return {"status": "success", "message": "Login successful.", "username": user['username']}
        else:
            return {"status": "error", "message": "Invalid email or password."}

    except mysql.connector.Error as err:
        return {"status": "error", "message": str(err)}
    finally:
        cursor.close()
        conn.close()