# ECHO 6 — High-Speed 512-bit ARX Authenticated Encryption Engine

**ECHO 6** is a zero-dependency, high-performance authenticated encryption library written in pure C with **AVX2 SIMD vectorization**, paired with a **Zero-Copy Python FFI wrapper** and designed for cross-language portability.

Built around a **512-bit ARX (Add-Rotate-Xor) state matrix** inspired by the Salsa20/ChaCha20 family, ECHO 6 combines raw multi-gigabyte throughput with strict defensive engineering: constant-time verification, anti-timing-oracle decryption, per-chunk streaming file authentication, and explicit RAM zeroization.

> **Project Status (v1.3.3 — Feature-Complete):** ECHO 6 has reached architectural maturity and is now in maintenance mode (security patches and minor fixes only). Next-generation cryptographic research (unified sponge/duplex permutations, Argon2id, and extended nonces) continues in ECHO 7 and ECHO 8.

> **Open Call for Security Research & Feedback:** Everyone is warmly encouraged to inspect the source code, test the implementation, hunt for potential cryptographic or memory vulnerabilities, and open Issues or Pull Requests. Any feedback, benchmark, or security review is welcome to help improve ECHO 6 and pave the way for future iterations (ECHO 7+).

> **Security Disclaimer:** ECHO 6 is an experimental cryptographic engineering and research project. While it implements modern defensive primitives (Encrypt-then-MAC, constant-time comparisons, CSPRNG nonces/salts, and memory wiping), its custom core constants and framing have not undergone formal multi-year public cryptanalysis. For regulated or mission-critical production workloads, prefer standardized algorithms such as **AES-256-GCM** or **ChaCha20-Poly1305** via `libsodium` or OpenSSL.

---

## Key Features

- **512-bit ARX Core (`echo6.c`)**: 4×4 matrix of 32-bit words, 20 rounds (10 column rounds + 10 diagonal rounds), feed-forward state addition, and domain-separated `"ECHO-512-V2-CORE"` initialization constants.
- **AVX2 8-Block Parallel Pipeline**: Processes 512 bytes per loop iteration using 256-bit SIMD registers, with automatic scalar fallback for ARM/non-AVX2 targets.
- **Full AEAD Security (`echo6_aead.c`)**:
  - **Hardware SHA-NI Acceleration**: Runtime CPUID detection (`EAX=7, EBX[29]`) offloads SHA-256 and PBKDF2 to dedicated instructions when available, with automatic scalar fallback. The SHA-NI implementation is compiled in an isolated translation unit or compilation configuration with AVX disabled (`-mno-avx`) to avoid unintended AVX/SSE transition penalties.
  - **Encrypt-then-MAC** using standalone SHA-256 and HMAC-SHA256.
  - **Key Separation**: 512-bit master key split into independent 256-bit encryption and 256-bit authentication keys.
  - **Anti-Oracle Design**: Constant-time tag comparison (`echo6_ct_memcmp`) and output-buffer wiping on authentication failure.
  - **Session API**: Derive the master key once (`echo6_derive_key`) and encrypt/decrypt high-frequency packets without repeating PBKDF2 overhead (enforces strict PBKDF2 bounds of 10,000 to 5,000,000 iterations to prevent CPU DoS; rotate session keys every ≤ 1M messages due to 64-bit random nonces).
- **Anti-Truncation File Streaming (`echo6_file.c`)**: Encrypts large files using approximately 2 MB of RAM and 1 MB chunks, supporting password-derived keys (`echo6_encrypt_file`) and direct 512-bit session keys (`echo6_encrypt_file_key`), with per-chunk HMAC-SHA256 authentication. Output is written to a uniquely named temporary file created with exclusive, owner-only permissions (`0600` on POSIX) and verified at stream closure (`fclose`) before being committed via platform-specific atomic filesystem operations (`MoveFileExA` / `link`), preventing accidental destination overwrites, partial output exposure, and TOCTOU hazards.
- **Zero-Dependency Python Wrapper (`echo6.py`)**: Direct `ctypes` interface with explicit key wiping (`wipe_key`) and installable Python package support through `pip`.
- **Post-Quantum LWE Key Encapsulation (`echo6_pq.c`)**: Experimental zero-dependency Learning With Errors (LWE) key encapsulation implementation, using a 640×640 matrix over $q = 2^{16}$, AVX2-assisted matrix expansion, and Fujisaki–Okamoto-style CCA transformation. This experimental construction is intended for research and requires independent cryptographic review before being relied upon for post-quantum security.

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
│   └── python/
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
├── pyproject.toml           # Python package metadata and pip installation
├── build.ps1                # Windows build script (MinGW-w64 GCC)
├── Makefile                 # Linux / macOS build script
├── LICENSE                  # Dual License (GNU AGPLv3 + Commercial)
├── SECURITY.md              # Vulnerability disclosure & security policy
└── README.md
```

---

## System-Wide Installation

ECHO 6 can be installed system-wide as a native C library and as a Python package.

### Windows (PowerShell + MinGW-w64)

From the project root:

```powershell
.\build.ps1 -InstallC
pip install .
```

The first command builds and installs the native ECHO 6 headers and libraries into the configured MinGW-w64 installation directories. The second installs the Python `echo6` package.

Ensure the MinGW-w64 compiler and its library directories are available in your environment.

### Linux / macOS

From the project root:

```bash
sudo make install
make install-python
```

The native installation places the headers and shared library in the configured system directories, typically under `/usr/local`. The Python installation installs the package into the active Python environment.

For isolated Python environments, activate the intended virtual environment before running `make install-python`.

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
from echo6 import Echo6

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

## C Quickstart

After installing ECHO 6 system-wide, include its public headers directly:

```c
#include <stdio.h>
#include <echo6.h>
#include <echo6_aead.h>
#include <echo6_file.h>

int main(void)
{
    const char *password = "MyStrongMasterPassword_2026!";

    /* 1. Encrypt a file using 200,000 PBKDF2 iterations (0 = default) */
    int res = echo6_encrypt_file(password, 0, "document.pdf", "document.echo6");
    if (res != ECHO6_OK) {
        fprintf(stderr, "Encryption failed (error code %d)\n", res);
        return 1;
    }
    printf("[OK] Encrypted to document.echo6\n");

    /* 2. Decrypt and verify integrity (fails if tampered or destination exists) */
    res = echo6_decrypt_file(password, "document.echo6", "document_restored.pdf");
    if (res != ECHO6_OK) {
        fprintf(stderr, "Decryption failed (error code %d)\n", res);
        return 1;
    }
    printf("[OK] Decrypted and verified: document_restored.pdf\n");

    return 0;
}
```

Compile and link against the installed library:

```bash
gcc -O3 app.c -lecho6 -o app
```

On systems where ECHO 6 is installed outside the default compiler search paths, specify the appropriate include and library directories using `-I` and `-L`.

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

## Supported Languages & Evolution

* [x] **C99 / C11 Core (`libecho6`)** — Native AVX2 engine, SHA-NI acceleration, streaming file API, and system-wide linking (`-lecho6`)
* [x] **Python (`ctypes` Zero-Copy)** — Native integration, session API, and ready-to-use `pip install .` packaging

### Next-Generation Research Roadmap (`ECHO 7` & `ECHO 8`)

With **ECHO 6 (`v1.3.3`)** now feature-complete and entering maintenance mode, active research moves to the next two iterations of the ECHO cryptographic family:

* **ECHO 7 (Compact & Unified Evolution)**:
  * **Unified Permutation Architecture**: Replaces the separate ARX stream + HMAC-SHA256 assembly with a single unified Sponge/Duplex or ARX-Poly1305 construction to double authenticated throughput (~2.2–2.8 GB/s) and cut code size in half.
  * **Memory-Hard KDF & Extended Nonces**: Upgrades password derivation to **Argon2id** (GPU/ASIC resistance) and expands session nonces to **128 bits** to eliminate key-rotation constraints.
  * **Compact Post-Quantum Keys**: Explores structured lattice parameters (Ring/Module-LWE) to reduce public key sizes from ~10 KB down to ~1.2 KB.
* **ECHO 8 (Parallel & Energy-Efficient Research)**:
  * **Deferred-Coupling SIMD Parallelism (`ECHO8-P`)**: Evolves multiple independent sub-states in parallel across wide vector lanes (AVX-512, ARM NEON/SVE, RISC-V Vector) to target **4–8 GB/s** on a single CPU core.
  * **Hardware Energy Optimization (`ECHO8-E`)**: Eliminates memory-heavy S-Boxes in favor of single-cycle logic gates (`XOR`, `AND`, wired rotations) to minimize silicon area and energy consumption (< 1 cycle/byte in software, sub-watt 800G datacenter throughput in ASIC/FPGA).
  * **256-bit Post-Quantum Symmetric Margin**: Sizes internal hidden state capacity ($\ge 512$ bits) to preserve a full 256-bit security margin against quantum Grover/Simon attacks.

---

## License & Commercial Use

ECHO 6 is available under a **Dual License**:

* **Open-Source & Research (GNU AGPLv3)**: Free to use, audit, and modify for open-source projects, provided any derivative work or hosted service is also licensed under **AGPLv3**.
* **Proprietary & Commercial Use**: Integrating ECHO 6 into closed-source or commercial products requires a **Commercial License**. Please contact the author to obtain commercial licensing terms.