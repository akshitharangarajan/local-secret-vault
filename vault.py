import base64
import getpass
import hashlib
import os
import secrets
import sqlite3
import string
import threading
import time
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

try:
    import pyperclip
    CLIPBOARD_AVAILABLE = True
except ImportError:
    CLIPBOARD_AVAILABLE = False

DB_FILE = "vault.db"
KDF_ITERATIONS = 480_000


def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derives a 32-byte URL-safe base64 Fernet key from the master password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode("utf-8")))


def hash_master_password(master_password: str, salt: bytes) -> str:
    """Creates a salted SHA-256 verifier hash to validate master password on login."""
    dk = hashlib.pbkdf2_hmac("sha256", master_password.encode("utf-8"), salt, KDF_ITERATIONS)
    return dk.hex()


def init_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS vault_meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            salt BLOB NOT NULL,
            verifier TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS secrets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service TEXT UNIQUE NOT NULL,
            username TEXT NOT NULL,
            encrypted_password BLOB NOT NULL,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    return conn


def authenticate(conn: sqlite3.Connection) -> Fernet:
    cur = conn.cursor()
    cur.execute("SELECT salt, verifier FROM vault_meta WHERE id = 1")
    row = cur.fetchone()

    if row is None:
        print("\n--- First-Time Vault Setup ---")
        while True:
            pw1 = getpass.getpass("Create Master Password (min 8 chars): ")
            if len(pw1) < 8:
                print("Password must be at least 8 characters.")
                continue
            pw2 = getpass.getpass("Confirm Master Password: ")
            if pw1 != pw2:
                print("Passwords do not match. Try again.")
                continue
            break

        salt = os.urandom(16)
        verifier = hash_master_password(pw1, salt)
        cur.execute("INSERT INTO vault_meta (id, salt, verifier) VALUES (1, ?, ?)", (salt, verifier))
        conn.commit()
        print("Vault initialized securely!\n")
        return Fernet(derive_key(pw1, salt))

    salt, stored_verifier = row
    for attempt in range(3):
        pw = getpass.getpass("Enter Master Password: ")
        if secrets.compare_digest(hash_master_password(pw, salt), stored_verifier):
            return Fernet(derive_key(pw, salt))
        print(f"Incorrect password ({2 - attempt} attempts remaining).")

    raise SystemExit("Too many failed attempts. Exiting.")


def generate_strong_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in pw)
            and any(c.isupper() for c in pw)
            and any(c.isdigit() for c in pw)
            and any(c in "!@#$%^&*()-_=+" for c in pw)
        ):
            return pw


def copy_with_auto_clear(secret_text: str, timeout: int = 15) -> None:
    if not CLIPBOARD_AVAILABLE:
        print(f"[Clipboard unavailable] Secret: {secret_text}")
        return
    try:
        pyperclip.copy(secret_text)
        print(f"Password copied to clipboard! Auto-clearing in {timeout} seconds...")

        def clear_later():
            time.sleep(timeout)
            if pyperclip.paste() == secret_text:
                pyperclip.copy("")

        threading.Thread(target=clear_later, daemon=True).start()
    except Exception:
        print(f"[Clipboard unavailable] Secret: {secret_text}")


def main():
    conn = init_db()
    fernet = authenticate(conn)
    cur = conn.cursor()

    while True:
        print("\n=== Local Encrypted Secret Vault ===")
        print("1. Add / Update Credential")
        print("2. Retrieve Credential (Auto-Clear Clipboard)")
        print("3. List Saved Services")
        print("4. Generate Strong Password")
        print("5. Delete Credential")
        print("6. Exit")
        choice = input("Select an option (1-6): ").strip()

        if choice == "1":
            service = input("Service name (e.g., GitHub, LeetCode): ").strip().lower()
            username = input("Username / Email: ").strip()
            gen = input("Auto-generate strong password? (y/n): ").strip().lower()
            raw_pw = generate_strong_password() if gen == "y" else getpass.getpass("Enter secret password: ")
            encrypted = fernet.encrypt(raw_pw.encode("utf-8"))
            cur.execute("""
                INSERT INTO secrets (service, username, encrypted_password, updated_at)
                VALUES (?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(service) DO UPDATE SET
                    username = excluded.username,
                    encrypted_password = excluded.encrypted_password,
                    updated_at = CURRENT_TIMESTAMP
            """, (service, username, encrypted))
            conn.commit()
            print(f"Saved encrypted entry for '{service}'.")

        elif choice == "2":
            service = input("Service name to retrieve: ").strip().lower()
            cur.execute("SELECT username, encrypted_password FROM secrets WHERE service = ?", (service,))
            row = cur.fetchone()
            if not row:
                print(f"No entry found for '{service}'.")
                continue
            username, encrypted = row
            try:
                decrypted = fernet.decrypt(encrypted).decode("utf-8")
                print(f"Service: {service} | Username: {username}")
                copy_with_auto_clear(decrypted, timeout=15)
            except InvalidToken:
                print("Decryption failed: data integrity check failed.")

        elif choice == "3":
            cur.execute("SELECT service, username, updated_at FROM secrets ORDER BY service ASC")
            rows = cur.fetchall()
            if not rows:
                print("Vault is currently empty.")
            else:
                print("\nSaved Services:")
                for svc, user, ts in rows:
                    print(f" - {svc} ({user}) [Updated: {ts}]")

        elif choice == "4":
            length_str = input("Password length (default 16): ").strip()
            length = int(length_str) if length_str.isdigit() and int(length_str) >= 8 else 16
            pw = generate_strong_password(length)
            copy_with_auto_clear(pw, timeout=15)

        elif choice == "5":
            service = input("Service name to delete: ").strip().lower()
            cur.execute("DELETE FROM secrets WHERE service = ?", (service,))
            conn.commit()
            print("Deleted." if cur.rowcount else f"No entry found for '{service}'.")

        elif choice == "6":
            conn.close()
            print("Vault locked!")
            break
        else:
            print("Invalid choice. Enter 1-6.")


if __name__ == "__main__":
    main()