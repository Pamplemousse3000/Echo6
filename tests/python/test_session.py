import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "bindings" / "python"))
from echo6 import Echo6, Echo6Error

engine = Echo6()
password = "MySuperStrongMasterPassword2026!"

print("=== 1. Session Opening (Single PBKDF2 Derivation) ===")
t_kdf0 = time.perf_counter()
master_key, salt = engine.derive_key(password)
t_kdf1 = time.perf_counter()
print(f"[OK] 512-bit master key derived in {t_kdf1 - t_kdf0:.3f} s (salt: {salt.hex()})")

try:
    print("\n=== 2. Throughput on 10,000 Short Messages (Session API) ===")
    msg = b"Real-time network packet ECHO 6 - Authenticated session."
    N_MSGS = 10_000

    t0 = time.perf_counter()
    ciphertexts = [engine.encrypt_with_key(msg, master_key) for _ in range(N_MSGS)]
    t1 = time.perf_counter()

    t2 = time.perf_counter()
    plaintexts = [engine.decrypt_with_key(ct, master_key) for ct in ciphertexts]
    t3 = time.perf_counter()

    assert plaintexts[0] == msg and plaintexts[-1] == msg
    print(f"[OK] Encryption: {N_MSGS / (t1 - t0):,.0f} messages/sec ({(t1 - t0)*1000:.1f} ms total)")
    print(f"[OK] Decryption: {N_MSGS / (t3 - t2):,.0f} messages/sec ({(t3 - t2)*1000:.1f} ms total)")

    print("\n=== 3. Throughput on 100 MB Without PBKDF2 (Zero-Copy + Session) ===")
    data_100mb = b"\x55" * (100 * 1024 * 1024)
    t4 = time.perf_counter()
    ct_100mb = engine.encrypt_with_key(data_100mb, master_key)
    t5 = time.perf_counter()

    t6 = time.perf_counter()
    pt_100mb = engine.decrypt_with_key(ct_100mb, master_key)
    t7 = time.perf_counter()

    assert pt_100mb == data_100mb
    print(f"[OK] 100 MB Encryption: {t5 - t4:.3f} s ({100 / (t5 - t4):.1f} MB/s)")
    print(f"[OK] 100 MB Decryption: {t7 - t6:.3f} s ({100 / (t7 - t6):.1f} MB/s)")

    print("\n=== 4. Anti-Tampering Test & Secure Closure (RAM Wipe) ===")
    tampered = bytearray(ciphertexts[0])
    tampered[20] ^= 0x80
    try:
        engine.decrypt_with_key(bytes(tampered), master_key)
        assert False, "Tampered ciphertext should have raised Echo6Error!"
    except Echo6Error as e:
        print(f"[OK] Tampering detected: {e}")

finally:
    engine.wipe_key(master_key)
    assert bytes(master_key) == b"\x00" * 64
    print("[OK] Master key wiped to zero in RAM.")