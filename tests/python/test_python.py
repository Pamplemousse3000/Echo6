import time
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "bindings" / "python"))

from echo6 import Echo6, Echo6Error

engine = Echo6()
password = "MySuperStrongMasterPassword2026!"

print("=== 1. Functional & Integrity Test ===")
message = "This is a secret protected by ECHO 6 (C AVX2 + AEAD engine)."
encrypted = engine.encrypt(message, password)
decrypted = engine.decrypt(encrypted, password).decode("utf-8")
assert decrypted == message
print("[OK] Encryption and decryption succeeded.")

print("\n=== 2. Weak Password Policy Test ===")
try:
    engine.encrypt(message, "1234")
    assert False, "Weak password should have raised Echo6Error!"
except Echo6Error as e:
    print(f"[OK] Rejection confirmed: {e}")

print("\n=== 3. Anti-Tampering Test (1 bit flipped) ===")
tampered = bytearray(encrypted)
tampered[40] ^= 0x01  # Flip a single bit in the ciphertext
try:
    engine.decrypt(bytes(tampered), password)
    assert False, "Tampered ciphertext should have raised Echo6Error!"
except Echo6Error as e:
    print(f"[OK] Tampering detected: {e}")

print("\n=== 4. Python -> echo6.dll Benchmark on 100 MB ===")
data_100mb = b"\xAA" * (100 * 1024 * 1024)
t0 = time.perf_counter()
cipher_100mb = engine.encrypt(data_100mb, password)
t1 = time.perf_counter()

t2 = time.perf_counter()
plain_100mb = engine.decrypt(cipher_100mb, password)
t3 = time.perf_counter()

assert plain_100mb == data_100mb
print(f"Full AEAD encryption (100 MB) : {t1 - t0:.3f} s ({100 / (t1 - t0):.1f} MB/s)")
print(f"Full AEAD decryption (100 MB) : {t3 - t2:.3f} s ({100 / (t3 - t2):.1f} MB/s)")