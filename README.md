# ECHO 6 — High-Speed 512-bit ARX Authenticated Encryption Engine

**ECHO 6** is a zero-dependency, high-performance authenticated encryption library written in pure C with **AVX2 SIMD vectorization**, paired with a **Zero-Copy Python FFI wrapper** and designed for cross-language portability.

Built around a **512-bit ARX (Add-Rotate-Xor) state matrix** inspired by the Salsa20/ChaCha20 family, ECHO 6 combines raw multi-gigabyte throughput with strict defensive engineering: constant-time verification, anti-timing-oracle decryption, per-chunk streaming file authentication, and explicit RAM zeroization.

> **Open Call for Security Research & Feedback:** Everyone is warmly encouraged to inspect the source code, test the implementation, hunt for potential cryptographic or memory vulnerabilities, and open Issues or Pull Requests. Any feedback, benchmark, or security review is welcome to help improve ECHO 6 and pave the way for future iterations (ECHO 7+).

> **Security Disclaimer:** ECHO 6 is an experimental cryptographic engineering and research project. While it implements modern defensive primitives (Encrypt-then-MAC, constant-time comparisons, CSPRNG nonces/salts, and memory wiping), its custom core constants and framing have not undergone formal multi-year public cryptanalysis. For regulated or mission-critical production workloads, prefer standardized algorithms such as **AES-256-GCM** or **ChaCha20-Poly1305** via `libsodium` or OpenSSL.

---


## Key Features

* **512-bit ARX Core (`echo6.c`)**: 4×4 matrix of 32-bit words, 20 rounds (10 column rounds + 10 diagonal rounds), feed-forward state addition, and domain-separated `"ECHO-512-V2-CORE"` initialization constants.
* **AVX2 8-Block Parallel Pipeline**: Processes 512 bytes per loop iteration using 256-bit SIMD registers, with automatic scalar fallback for ARM/non-AVX2 targets.
* **Full AEAD Security (`echo6_aead.c`)**:
  * **Hardware SHA-NI Acceleration**: Runtime CPUID detection (`EAX=7, EBX[29]`) offloads SHA-256 and PBKDF2 to dedicated silicon instructions when available, with automatic scalar fallback.
  * **Encrypt-then-MAC** using standalone SHA-256 and HMAC-SHA256.
  * **Key Separation**: 512-bit master key split into independent 256-bit encryption and 256-bit authentication keys.
  * **Anti-Oracle Design**: Full ciphertext decryption precedes constant-time tag comparison (`echo6_ct_memcmp`), wiping output buffers immediately on authentication failure.
  * **Session API**: Derive the master key once (`echo6_derive_key`) and encrypt/decrypt high-frequency packets without repeating PBKDF2 overhead.
* **Anti-Truncation File Streaming (`echo6_file.c`)**: Encrypts multi-gigabyte files using ~2 MB of RAM via 1 MB chunks, supporting both password-derived keys (`echo6_encrypt_file`) and direct 512-bit Post-Quantum / session keys (`echo6_encrypt_file_key`), with per-chunk HMAC-SHA256 authentication and OS-level same-file overwrite protection.
* **Zero-Dependency Python Wrapper (`bindings/python/echo6.py`)**: Direct `ctypes` Zero-Copy interface with explicit key wiping (`wipe_key`).
* **Post-Quantum LWE Key Encapsulation (`echo6_pq.c`)**: Zero-dependency matrix Learning With Errors (640×640, $q = 2^{16}$) key exchange accelerated by ECHO 6 AVX2 matrix expansion, featuring constant-time **Fujisaki-Okamoto CCA2 implicit rejection** to establish 512-bit session keys without ever transmitting a password.

---

## Benchmarks

Measured on a single CPU core (Windows x86_64, `gcc -O3 -march=native`):

| Operation | Throughput / Rate | Latency |
| :--- | :--- | :--- |
| **Raw Keystream (C AVX2)** | **2,725.21 MB/s (2.66 GB/s)** | 0.35 ns / byte |
| **Raw Keystream (C Scalar)** | **539.32 MB/s (0.53 GB/s)** | 1.77 ns / byte |
| **Full AEAD Session (C Native AVX2 + SHA-NI)** | **1,100.96 MB/s (1.07 GB/s)** | ~0.91 ns / byte |
| **Full AEAD Session (Python Zero-Copy, 100 MB)** | **807.3 MB/s** | ~1.24 ns / byte |
| **PBKDF2-HMAC-SHA256 (200,000 iters, SHA-NI)** | **~23 derivations/sec** | **43.0 ms** |
| **High-Frequency Packet Rate (Python Session)** | **~250,000 msgs/sec** | ~4.0 µs / msg |
| **Disk Streaming AEAD (`echo6_file.c`)** | **~72.6 MB/s** | Includes PBKDF2-200k + Disk I/O |
| **Post-Quantum Keypair Gen (`echo6_pq`)** | **~816 keypairs/sec** | **1.225 ms** |
| **Post-Quantum Encapsulation (`echo6_pq`)** | **~1,670 encaps/sec** | **0.599 ms** |
| **Post-Quantum Decapsulation (`echo6_pq`)** | **~1,833 decaps/sec** | **0.545 ms** |
---

## Project Structure

```text
Echo6/
├── core/
│   ├── include/
│   │   ├── echo6.h          # 512-bit ARX stream core API
│   │   ├── echo6_aead.h     # SHA-256, HMAC, PBKDF2, Password & Session AEAD
│   │   ├── echo6_file.h     # Chunked streaming file encryption API
│   │   └── echo6_pq.h       # Post-Quantum LWE Key Encapsulation (CCA2) API
│   └── src/
│       ├── echo6.c
│       ├── echo6_aead.c
│       ├── echo6_file.c
│       └── echo6_pq.c
├── bindings/
│   ├── __init__.py
│   └── python/
│       ├── __init__.py
│       └── echo6.py         # Zero-copy ctypes wrapper + PQ KEM
├── tests/
│   ├── c/
│   │   ├── test_kat.c       # Known Answer Tests (KAT)
│   │   ├── bench_echo6.c    # 1 GB raw throughput benchmark
│   │   ├── audit_echo6.c    # Canary bounds, AVX2 parity, RNG & timing audit
│   │   └── test_pq.c
│   └── python/
│       ├── test_python.py   # Password AEAD & tamper tests
│       ├── test_session.py  # Session key derivation & high-rate benchmark
│       ├── test_file.py     # Streaming file & anti-overwrite tests
│       └── test_pq.py       # Post-Quantum key exchange & CCA2 rejection tests
├── build.ps1                # Windows build script (MinGW-w64 GCC)
├── Makefile                 # Linux / macOS build script
├── LICENSE                  # Dual License (GNU AGPLv3 + Commercial)
└── README.md
```

---


## Build & Run

### Windows (PowerShell + MinGW-w64 GCC)
```powershell
.\build.ps1

# Run C security audit and Known Answer Tests
.\build\test_kat.exe
.\build\audit_echo6.exe
.\build\test_pq.exe

# Run Python integration & session benchmarks
python tests/python/test_python.py
python tests/python/test_session.py
python tests/python/test_file.py
python tests/python/test_pq.py
```

### Linux / macOS
```bash
make test
```

---

## Python Quickstart

```python
from bindings.python.echo6 import Echo6

engine = Echo6()
password = "MyStrongMasterPassword_2026!"

# 1. One-shot password encryption
ciphertext = engine.encrypt("Top secret payload", password)
plaintext = engine.decrypt(ciphertext, password)

# 2. High-speed session mode (derive key once)
master_key, salt = engine.derive_key(password)
try:
    packet = engine.encrypt_with_key(b"Real-time message", master_key)
    recovered = engine.decrypt_with_key(packet, master_key)
finally:
    engine.wipe_key(master_key)

# 3. Streaming large files
engine.encrypt_file("archive.zip", "archive.zip.echo6", password)
engine.decrypt_file("archive.zip.echo6", "archive_restored.zip", password)

# 4. Post-Quantum Key Exchange (messages + multi-GB files without sending a password)
alice_pk, alice_sk = engine.pq_keypair()
pq_capsule, bob_key = engine.pq_encapsulate(alice_pk)
alice_key = engine.pq_decapsulate(alice_sk, pq_capsule)

try:
    msg_ct = engine.encrypt_with_key(b"Post-quantum authenticated message", bob_key)
    msg_pt = engine.decrypt_with_key(msg_ct, alice_key)

    engine.encrypt_file_with_key("secret_video.mp4", "secret_video.mp4.echo6", bob_key)
    engine.decrypt_file_with_key("secret_video.mp4.echo6", "restored_video.mp4", alice_key)
finally:
    engine.wipe_key(alice_sk)
    engine.wipe_key(alice_key)
    engine.wipe_key(bob_key)
```

---

## Known Answer Tests (KAT)

Official 512-bit (64-byte) reference outputs for `echo6_block`:

* **KAT 1** (`key = 0x00*32`, `counter = 0`, `nonce = 0x00*8`):
  `1ad68f269db195d89dc09326ad59923d75ea068360533889fbf6126456409568530d1b18161bd14c6396a96400e99bc79d3f4e955f74b2c17d64eb16576212d7`
* **KAT 2** (`key = 0x00*32`, `counter = 1`, `nonce = 0x00*8`):
  `b334dc0291ec929eb3de79c0cb5538344cd86068cc38232edac577a31be60548c608c3461056f9f944062ae85f16fcd8af4f35eef2809add30649359ced48b75`
* **KAT 3** (`key = LE32(1..8)`, `counter = 1`, `nonce = 0x0807060504030201`):
  `1f0830430d73fa8948383247d61fcf59ecdba4eff1ff49c69736d6cf48053dc66f52db1b17130c4f7d0a0a2e45a7590a00ae389e2c9e73d59f8e1e71e21303ee`

---

## Language Bindings Roadmap

* [x] **C99 / C11 Core (`libecho6`)** — Native AVX2 engine & streaming
* [x] **Python (`ctypes` Zero-Copy)** — Scripting & backend integration
* [ ] **C++ (RAII Wrapper)** — Native zero-overhead desktop & embedded integration
* [ ] **Rust (Safe FFI Crate)** — Systems programming & memory-safe bindings
* [ ] **Go (`cgo`) / C# (`P/Invoke`)** — Cloud services & Windows ecosystem

## License & Commercial Use

ECHO 6 is available under a **Dual License**:

* **Open-Source & Research (GNU AGPLv3)**: Free to use, audit, and modify for open-source projects, provided any derivative work or hosted service is also licensed under **AGPLv3**.
* **Proprietary & Commercial Use**: Integrating ECHO 6 into closed-source or commercial products requires a **Commercial License**. Please contact the author to obtain commercial licensing terms.