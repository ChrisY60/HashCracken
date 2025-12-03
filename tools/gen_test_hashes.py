import os
import hashlib
import secrets
import bcrypt
from argon2 import PasswordHasher

OUT_DIR = "test_hashes"
os.makedirs(OUT_DIR, exist_ok=True)

passwords = [
    "11",
    "a4R",
    "letmein2025",
    "Qwerty#1",
    "dutchName2024",
]

def write_lines(filename, lines):
    with open(os.path.join(OUT_DIR, filename), "w", encoding="utf-8") as f:
        for line in lines:
            f.write(line + "\n")
    print(f"Wrote {len(lines)} lines to {filename}")

md5_lines = [hashlib.md5(p.encode()).hexdigest() for p in passwords]
write_lines("hashes_md5.txt", md5_lines)

sha256_lines = [hashlib.sha256(p.encode()).hexdigest() for p in passwords]
write_lines("hashes_sha256.txt", sha256_lines)

sha1_lines = [hashlib.sha1(p.encode()).hexdigest() for p in passwords]
write_lines("hashes_sha1.txt", sha1_lines)

salted_lines = []
for p in passwords:
    salt = secrets.token_hex(8)  # 16 hex chars = 8 bytes
    h = hashlib.sha256((salt + p).encode()).hexdigest()
    salted_lines.append(f"{salt}:{h}")
write_lines("hashes_salted_sha256.txt", salted_lines)

pbkdf2_lines = []
iters = 100_000
for p in passwords:
    salt = secrets.token_hex(8)
    dk = hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), iters)
    pbkdf2_lines.append(f"{iters}${salt}${dk.hex()}")
write_lines("hashes_pbkdf2_sha256.txt", pbkdf2_lines)

bcrypt_lines = []
bcrypt_rounds = 12
for p in passwords:
    hashed = bcrypt.hashpw(p.encode(), bcrypt.gensalt(rounds=bcrypt_rounds))
    bcrypt_lines.append(hashed.decode())
write_lines("hashes_bcrypt.txt", bcrypt_lines)

argon2_lines = []
ph = PasswordHasher(time_cost=2, memory_cost=10240, parallelism=2)  # conservative test params
for p in passwords:
    h = ph.hash(p)
    argon2_lines.append(h)
write_lines("hashes_argon2.txt", argon2_lines)
