import os
import time
from pathlib import Path
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "bindings" / "python"))

from echo6 import Echo6, Echo6Error

engine = Echo6()
password = "MySuperStrongMasterPassword2026!"

src = Path("test_source.bin")
enc = Path("test_source.bin.echo6")
dec = Path("test_restored.bin")

# Create a 15 MB test file (multiple 1 MB chunks)
print("Creating a 15 MB test file...")
src.write_bytes(os.urandom(15 * 1024 * 1024))

t0 = time.perf_counter()
engine.encrypt_file(src, enc, password)
t1 = time.perf_counter()
print(f"[OK] File encrypted in {t1 - t0:.3f} s ({15 / (t1 - t0):.1f} MB/s)")

t2 = time.perf_counter()
engine.decrypt_file(enc, dec, password)
t3 = time.perf_counter()
assert src.read_bytes() == dec.read_bytes()
print(f"[OK] File decrypted and verified identical in {t3 - t2:.3f} s ({15 / (t3 - t2):.1f} MB/s)")

# Anti-truncation test (strip the last 10 bytes)
data = enc.read_bytes()
enc.write_bytes(data[:-10])
try:
    engine.decrypt_file(enc, dec, password)
except Echo6Error as e:
    print(f"[OK] Truncation blocked: {e}")
    assert not dec.exists(), "The partial output file should have been deleted!"

# Anti-overwrite test (identical source and destination paths, including relative alias)
src.write_bytes(b"Critical data that must never be overwritten!" * 50)
original_content = src.read_bytes()

for alias in (src, Path(".") / src.name):
    try:
        engine.encrypt_file(src, alias, password)
        assert False, "encrypt_file should have rejected identical paths!"
    except Echo6Error:
        assert src.read_bytes() == original_content, "Source file was corrupted!"

    try:
        engine.decrypt_file(src, alias, password)
        assert False, "decrypt_file should have rejected identical paths!"
    except Echo6Error:
        assert src.read_bytes() == original_content, "Source file was corrupted!"

print("[OK] Same-file overwrite blocked (exact & relative paths) with zero data loss.")


# Clean up temporary files
for f in (src, enc, dec):
    if f.exists():
        f.unlink()