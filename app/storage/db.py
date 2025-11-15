# app/storage/database.py
import mysql.connector
import yaml
import hmac
import os
import hashlib # Still need this for the manual hashing process

def get_db_connection():
    with open('config.yaml', 'r') as f:
        config = yaml.safe_load(f)['database']
    return mysql.connector.connect(**config)

def register_user(email, username, password):
    salt = os.urandom(16)
    # Concatenate salt and password bytes then hash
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
        return {"status": "error", "message": "Email or username already exists." if err.errno == 1062 else str(err)}
    finally:
        cursor.close()
        conn.close()

def verify_user(email, password):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
        user = cursor.fetchone()
        if not user:
            return {"status": "error", "message": "Invalid email or password."}

        # Re-compute the hash with the stored salt
        hasher = hashlib.sha256()
        hasher.update(user['salt'])
        hasher.update(password.encode('utf-8'))
        computed_hash = hasher.hexdigest()

        if hmac.compare_digest(computed_hash, user['pwd_hash']):
            return {"status": "success", "message": "Login successful.", "username": user['username']}
        else:
            return {"status": "error", "message": "Invalid email or password."}
    finally:
        cursor.close()
        conn.close()