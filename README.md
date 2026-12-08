# Local Encrypted Secret Vault

A command-line credential and secret manager built in Python that encrypts sensitive passwords locally using symmetric authenticated encryption before storing them in SQLite.

## Features
- **Master Password Protection:** Single master password locks the entire vault; never stored in plaintext or hash form that reveals the key.
- **Encrypted Credential Storage:** Stores service names, usernames, and encrypted secrets in a local SQLite database (`vault.db`).
- **Strong Password Generator:** Generates cryptographically random passwords (`secrets` module) enforcing uppercase, lowercase, digits, and symbols.
- **Clipboard Auto-Clear:** Automatically wipes retrieved or generated passwords from the system clipboard after 15 seconds.

## Security Architecture
- **Key Derivation (`PBKDF2HMAC-SHA256`):** Derives a 256-bit key in memory from the master password and a random 16-byte salt (`480,000` iterations).
- **Authenticated Encryption (`Fernet` / AES-128-CBC + HMAC-SHA256):** Encrypts every stored secret and verifies data integrity before decryption.
- **Constant-Time Verification:** Uses `secrets.compare_digest` to prevent timing attacks during login checks.

## Setup & Usage
```bash
git clone [https://github.com/akshitharangarajan/local-secret-vault.git](https://github.com/akshitharangarajan/local-secret-vault.git)
cd local-secret-vault
pip install -r requirements.txt
python vault.py