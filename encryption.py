"""
encryption.py
--------------
Data Encryption Module - simulates protecting files before they are
placed into "cloud storage".

Uses the `cryptography` library's Fernet recipe (AES-128 in CBC mode
with HMAC authentication under the hood) for authenticated symmetric
encryption.

Flow:
    Original File -> Encryption -> Encrypted "Cloud Storage"
"""

import os
from cryptography.fernet import Fernet, InvalidToken

from database import log_event

KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secret.key")
CLOUD_STORAGE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cloud_storage")


def _ensure_storage_dir():
    os.makedirs(CLOUD_STORAGE_DIR, exist_ok=True)


def generate_key():
    """Generate and persist a new Fernet key (only if one doesn't exist)."""
    if not os.path.exists(KEY_FILE):
        key = Fernet.generate_key()
        with open(KEY_FILE, "wb") as f:
            f.write(key)
    return load_key()


def load_key():
    if not os.path.exists(KEY_FILE):
        return generate_key()
    with open(KEY_FILE, "rb") as f:
        return f.read()


def encrypt_file(input_path: str, username: str = "system"):
    """
    Encrypt a file and 'upload' it (copy) into the simulated cloud
    storage folder with a .enc extension. Returns the output path.
    """
    _ensure_storage_dir()
    key = load_key()
    fernet = Fernet(key)

    with open(input_path, "rb") as f:
        data = f.read()

    encrypted = fernet.encrypt(data)

    filename = os.path.basename(input_path) + ".enc"
    output_path = os.path.join(CLOUD_STORAGE_DIR, filename)
    with open(output_path, "wb") as f:
        f.write(encrypted)

    log_event(username, "FILE_ENCRYPTED", f"{input_path} -> {output_path}")
    return output_path


def decrypt_file(encrypted_path: str, output_path: str, username: str = "system"):
    """Decrypt a .enc file back to its original contents."""
    key = load_key()
    fernet = Fernet(key)

    with open(encrypted_path, "rb") as f:
        token = f.read()

    try:
        decrypted = fernet.decrypt(token)
    except InvalidToken:
        log_event(username, "DECRYPTION_FAILED", encrypted_path)
        raise ValueError("Decryption failed: invalid key or corrupted file.")

    with open(output_path, "wb") as f:
        f.write(decrypted)

    log_event(username, "FILE_DECRYPTED", f"{encrypted_path} -> {output_path}")
    return output_path


if __name__ == "__main__":
    # quick self-test
    _ensure_storage_dir()
    test_file = os.path.join(CLOUD_STORAGE_DIR, "sample.txt")
    with open(test_file, "w") as f:
        f.write("This is confidential cloud data.")

    enc_path = encrypt_file(test_file)
    print("Encrypted ->", enc_path)

    dec_path = os.path.join(CLOUD_STORAGE_DIR, "sample_decrypted.txt")
    decrypt_file(enc_path, dec_path)
    print("Decrypted ->", dec_path)
