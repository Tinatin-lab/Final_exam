import hashlib
import json
import os

# --------------------------
# Utility Functions
# --------------------------

def compute_hashes(file_path):
    hashes = {'SHA256': '', 'SHA1': '', 'MD5': ''}
    with open(file_path, 'rb') as f:
        data = f.read()
        hashes['SHA256'] = hashlib.sha256(data).hexdigest()
        hashes['SHA1'] = hashlib.sha1(data).hexdigest()
        hashes['MD5'] = hashlib.md5(data).hexdigest()
    return hashes

def save_hashes(hashes, json_path):
    with open(json_path, 'w') as f:
        json.dump(hashes, f, indent=4)

def load_hashes(json_path):
    with open(json_path, 'r') as f:
        return json.load(f)

def check_integrity(file_path, saved_hashes):
    current_hashes = compute_hashes(file_path)
    integrity_passed = True
    print(f"\nComparing hashes for '{file_path}':")
    for key in saved_hashes:
        print(f"{key} - Saved: {saved_hashes[key]}  Current: {current_hashes[key]}")
        if saved_hashes[key] != current_hashes[key]:
            print(f"WARNING: {key} mismatch detected!")
            integrity_passed = False
    if integrity_passed:
        print(f"Integrity check PASSED for '{file_path}'! All hashes match.\n")
    else:
        print(f"Integrity check FAILED for '{file_path}'! File has been modified.\n")
    return integrity_passed

# --------------------------
# Step 1: Create original file
# --------------------------
original_file = 'original.txt'
with open(original_file, 'w') as f:
    f.write('This is the original file content for integrity check.')

# Compute hashes and save
hashes_file = 'hashes.json'
hashes = compute_hashes(original_file)
save_hashes(hashes, hashes_file)
print(f"Hashes saved in {hashes_file}:")
print(json.dumps(hashes, indent=4))

# --------------------------
# Step 2: Simulate tampering
# --------------------------
tampered_file = 'tampered.txt'
with open(tampered_file, 'w') as f:
    f.write('This file has been tampered!')

# --------------------------
# Step 3: Check integrity
# --------------------------
print('Checking integrity for original file:')
saved_hashes = load_hashes(hashes_file)
check_integrity(original_file, saved_hashes)

print('Checking integrity for tampered file:')
check_integrity(tampered_file, saved_hashes)

