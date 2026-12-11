import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "bindings" / "python"))
from echo6 import Echo6, Echo6Error

engine = Echo6()

pq_src = Path("pq_test_src.bin")
pq_enc = Path("pq_test_src.bin.echo6")
pq_dec = Path("pq_test_dec.bin")

alice_sk = None
alice_master_key = None
bob_master_key = None
fake_alice_key = None

try:
    for f in (pq_src, pq_enc, pq_dec):
        f.unlink(missing_ok=True)

    print("=== 1. Alice Generates Post-Quantum LWE Keypair (640x640 Matrix) ===")
    t0 = time.perf_counter()
    alice_pk, alice_sk = engine.pq_keypair()
    t1 = time.perf_counter()
    print(f"[OK] Keypair generated in {(t1 - t0)*1000:.2f} ms (PK: {len(alice_pk)} B, SK: {len(alice_sk)} B)")

    print("\n=== 2. Bob Encapsulates a 512-bit Session Key for Alice ===")
    t2 = time.perf_counter()
    pq_ciphertext, bob_master_key = engine.pq_encapsulate(alice_pk)
    t3 = time.perf_counter()
    print(f"[OK] Encapsulation completed in {(t3 - t2)*1000:.2f} ms (Ciphertext: {len(pq_ciphertext)} B)")

    print("\n=== 3. Alice Decapsulates the Shared Master Key ===")
    t4 = time.perf_counter()
    alice_master_key = engine.pq_decapsulate(alice_sk, pq_ciphertext)
    t5 = time.perf_counter()
    assert bytes(alice_master_key) == bytes(bob_master_key), "Master keys do not match!"
    print(f"[OK] Decapsulation completed in {(t5 - t4)*1000:.2f} ms — Shared 512-bit key matches!")

    print("\n=== 4. Authenticated Communication Without Sending Any Password ===")
    secret_msg = b"Top-secret post-quantum message protected by ECHO 6 AEAD!"
    encrypted_packet = engine.encrypt_with_key(secret_msg, bob_master_key)
    decrypted_packet = engine.decrypt_with_key(encrypted_packet, alice_master_key)
    assert decrypted_packet == secret_msg
    print("[OK] Message encrypted by Bob and decrypted by Alice seamlessly.")

    print("\n=== 5. CCA2 Implicit Rejection Test (Tampered PQ Ciphertext) ===")
    tampered_ct = bytearray(pq_ciphertext)
    tampered_ct[100] ^= 0x04  # Flip 1 bit in matrix U
    fake_alice_key = engine.pq_decapsulate(alice_sk, bytes(tampered_ct))
    assert bytes(fake_alice_key) != bytes(bob_master_key), "Implicit rejection failed!"
    try:
        engine.decrypt_with_key(encrypted_packet, fake_alice_key)
        assert False, "Decryption should have failed with rejected key!"
    except Echo6Error as e:
        print(f"[OK] Tampered capsule implicitly rejected: {e}")

    # 6. End-to-End Post-Quantum File Streaming (Bob -> Alice without password)
    pq_src.write_bytes(b"Post-Quantum 512-bit Key File Streaming Payload! " * 50000)  # ~2.4 MB
    engine.encrypt_file_with_key(pq_src, pq_enc, bob_master_key)
    engine.decrypt_file_with_key(pq_enc, pq_dec, alice_master_key)
    assert pq_src.read_bytes() == pq_dec.read_bytes()
    print("[OK] 6. Post-Quantum streaming file transfer verified between Bob and Alice!")

finally:
    for f in (pq_src, pq_enc, pq_dec):
        f.unlink(missing_ok=True)

    for key_buf in (alice_sk, alice_master_key, bob_master_key, fake_alice_key):
        if key_buf is not None:
            engine.wipe_key(key_buf)
    print("\n[OK] All Post-Quantum keys wiped from RAM.")