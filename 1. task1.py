#!/usr/bin/env python3
import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asympadding
from cryptography.hazmat.primitives import serialization, padding, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# -------------------------------
# File paths
# -------------------------------
PLAINTEXT_FILE = "message.txt"
ENCRYPTED_MSG_FILE = "encrypted_message.bin"
AES_KEY_ENCRYPTED_FILE = "aes_key_encrypted.bin"
DECRYPTED_FILE = "decrypted_message.txt"
PRIVATE_KEY_FILE = "private_key.pem"
PUBLIC_KEY_FILE = "public_key.pem"
IV_FILE = "iv.bin"

# -------------------------------
# Step 0: Prepare message
# -------------------------------
message = b"Hello from User B to User A. This message is confidential."
with open(PLAINTEXT_FILE, "wb") as f:
    f.write(message)

# -------------------------------
# Step 1: Generate RSA key pair (User A)
# -------------------------------
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key = private_key.public_key()

# Save private key
with open(PRIVATE_KEY_FILE, "wb") as f:
    f.write(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    ))

# Save public key
with open(PUBLIC_KEY_FILE, "wb") as f:
    f.write(public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ))

# -------------------------------
# Step 2: User B generates AES key + IV
# -------------------------------
aes_key = os.urandom(32)  # AES-256 key
iv = os.urandom(16)       # AES block size
with open(IV_FILE, "wb") as f:
    f.write(iv)

# -------------------------------
# Step 3: Encrypt message using AES-256-CBC with PKCS7 padding
# -------------------------------
with open(PLAINTEXT_FILE, "rb") as f:
    plaintext = f.read()

padder = padding.PKCS7(128).padder()
padded_data = padder.update(plaintext) + padder.finalize()

cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
encryptor = cipher.encryptor()
ciphertext = encryptor.update(padded_data) + encryptor.finalize()

with open(ENCRYPTED_MSG_FILE, "wb") as f:
    f.write(ciphertext)

# -------------------------------
# Step 4: Encrypt AES key with RSA public key
# -------------------------------
encrypted_aes_key = public_key.encrypt(
    aes_key,
    asympadding.OAEP(
        mgf=asympadding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
with open(AES_KEY_ENCRYPTED_FILE, "wb") as f:
    f.write(encrypted_aes_key)

# -------------------------------
# Step 5: User A decrypts AES key
# -------------------------------
with open(AES_KEY_ENCRYPTED_FILE, "rb") as f:
    encrypted_aes_key = f.read()

decrypted_aes_key = private_key.decrypt(
    encrypted_aes_key,
    asympadding.OAEP(
        mgf=asympadding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

# -------------------------------
# Step 6: User A decrypts message
# -------------------------------
with open(ENCRYPTED_MSG_FILE, "rb") as f:
    ciphertext = f.read()
with open(IV_FILE, "rb") as f:
    iv = f.read()

cipher = Cipher(algorithms.AES(decrypted_aes_key), modes.CBC(iv))
decryptor = cipher.decryptor()
padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

unpadder = padding.PKCS7(128).unpadder()
plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()

with open(DECRYPTED_FILE, "wb") as f:
    f.write(plaintext)

print("Encryption and decryption complete!")
print(f"Files generated:\n- {PRIVATE_KEY_FILE}\n- {PUBLIC_KEY_FILE}\n- {PLAINTEXT_FILE}\n- {ENCRYPTED_MSG_FILE}\n- {AES_KEY_ENCRYPTED_FILE}\n- {DECRYPTED_FILE}\n- {IV_FILE}")

