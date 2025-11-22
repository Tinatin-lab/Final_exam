#!/usr/bin/env python3
import os
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asympadding
from cryptography.hazmat.primitives import serialization, padding, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# -------------------------------
# File paths
# -------------------------------
PLAINTEXT_FILE = "alice_message.txt"
ENCRYPTED_FILE = "encrypted_file.bin"
AES_KEY_ENCRYPTED_FILE = "aes_key_encrypted.bin"
DECRYPTED_FILE = "decrypted_message.txt"
PRIVATE_KEY_FILE = "private.pem"
PUBLIC_KEY_FILE = "public.pem"
IV_FILE = "iv.bin"

# -------------------------------
# Step 0: Prepare Alice's message
# -------------------------------
message = b"Hello Bob, this is a confidential file from Alice."
with open(PLAINTEXT_FILE, "wb") as f:
    f.write(message)

# Compute original SHA-256 hash
with open(PLAINTEXT_FILE, "rb") as f:
    original_hash = hashlib.sha256(f.read()).hexdigest()
print("Original file SHA-256:", original_hash)

# -------------------------------
# Step 1: Generate Bob's RSA key pair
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
# Step 2: Alice generates AES-256 key + IV
# -------------------------------
aes_key = os.urandom(32)  # 256-bit key
iv = os.urandom(16)       # AES block size
with open(IV_FILE, "wb") as f:
    f.write(iv)

# -------------------------------
# Step 3: Encrypt Alice's file with AES-256-CBC
# -------------------------------
with open(PLAINTEXT_FILE, "rb") as f:
    plaintext = f.read()

padder = padding.PKCS7(128).padder()
padded_plaintext = padder.update(plaintext) + padder.finalize()

cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
encryptor = cipher.encryptor()
ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()

with open(ENCRYPTED_FILE, "wb") as f:
    f.write(ciphertext)

# -------------------------------
# Step 4: Encrypt AES key using Bob's RSA public key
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
# Step 5: Bob decrypts AES key with his RSA private key
# -------------------------------
with open(AES_KEY_ENCRYPTED_FILE, "rb") as f:
    encrypted_key_from_alice = f.read()

decrypted_aes_key = private_key.decrypt(
    encrypted_key_from_alice,
    asympadding.OAEP(
        mgf=asympadding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

# -------------------------------
# Step 6: Bob decrypts the file using AES key and IV
# -------------------------------
with open(ENCRYPTED_FILE, "rb") as f:
    encrypted_data = f.read()
with open(IV_FILE, "rb") as f:
    iv = f.read()

cipher = Cipher(algorithms.AES(decrypted_aes_key), modes.CBC(iv))
decryptor = cipher.decryptor()
padded_plaintext = decryptor.update(encrypted_data) + decryptor.finalize()

unpadder = padding.PKCS7(128).unpadder()
decrypted_data = unpadder.update(padded_plaintext) + unpadder.finalize()

with open(DECRYPTED_FILE, "wb") as f:
    f.write(decrypted_data)

# -------------------------------
# Step 7: Verify SHA-256 hash for integrity
# -------------------------------
with open(DECRYPTED_FILE, "rb") as f:
    decrypted_hash = hashlib.sha256(f.read()).hexdigest()

print("Decrypted file SHA-256:", decrypted_hash)
if decrypted_hash == original_hash:
    print("Integrity check passed! File was transmitted securely.")
else:
    print("Integrity check failed! File may have been tampered with.")

# -------------------------------
# Done
# -------------------------------
print("\nFiles generated:")
print(f"- {PLAINTEXT_FILE}")
print(f"- {ENCRYPTED_FILE}")
print(f"- {AES_KEY_ENCRYPTED_FILE}")
print(f"- {DECRYPTED_FILE}")
print(f"- {PUBLIC_KEY_FILE}")
print(f"- {PRIVATE_KEY_FILE}")
print(f"- {IV_FILE}")

