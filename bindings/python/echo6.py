import ctypes
import os
import sys
from pathlib import Path
from typing import Union

# Error codes aligned with echo6_aead.h and echo6_file.h
ECHO6_OK = 0
ECHO6_ERR_INVALID_ARG = -1
ECHO6_ERR_WEAK_PASS = -2
ECHO6_ERR_BAD_FORMAT = -3
ECHO6_ERR_AUTH_FAILED = -4
ECHO6_ERR_RNG_FAILED = -5
ECHO6_ERR_IO_FAILED = -6

ECHO6_OVERHEAD = 66
ECHO6_DEFAULT_ITERS = 200_000

ECHO6_KEY_OVERHEAD = 46

ECHO6_PQ_PK_BYTES = 10272
ECHO6_PQ_SK_BYTES = 20576
ECHO6_PQ_CT_BYTES = 10368

BufferLike = Union[bytes, bytearray, memoryview]


class Echo6Error(Exception):
    """Exception raised upon a cryptographic or I/O error in libecho6."""


def _as_uint8_ptr(buf: BufferLike) -> tuple[ctypes.POINTER(ctypes.c_uint8), int]:
    """Returns a zero-copy ctypes uint8 pointer and length for bytes, bytearray, or memoryview."""
    mv = memoryview(buf)
    if mv.ndim != 1 or mv.format != "B":
        mv = mv.cast("B")
    length = len(mv)
    if length == 0:
        return ctypes.POINTER(ctypes.c_uint8)(), 0
    if mv.readonly:
        c_buf = (ctypes.c_uint8 * length).from_buffer_copy(mv)
    else:
        c_buf = (ctypes.c_uint8 * length).from_buffer(mv)
    return ctypes.cast(c_buf, ctypes.POINTER(ctypes.c_uint8)), length


class Echo6:
    def __init__(self, dll_path: str | Path | None = None):
        if dll_path is None:
            if os.name == "nt":
                lib_name = "echo6.dll"
            elif sys.platform == "darwin":
                lib_name = "libecho6.dylib"
            else:
                lib_name = "libecho6.so"

            here = Path(__file__).resolve().parent
            local_dll = here / lib_name
            build_dll = here.parents[1] / "build" / lib_name

            if local_dll.exists():
                target = str(local_dll)
            elif build_dll.exists():
                target = str(build_dll)
            else:
                # Fallback to system library search paths (/usr/local/lib, PATH, etc.)
                target = lib_name
        else:
            target = str(dll_path)

        self._lib = ctypes.CDLL(target)
        self._bind_functions()

    def _bind_functions(self) -> None:
        # In-memory encryption
        self._lib.echo6_encrypt_password.argtypes = [
            ctypes.c_char_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self._lib.echo6_encrypt_password.restype = ctypes.c_int

        # In-memory decryption
        self._lib.echo6_decrypt_password.argtypes = [
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self._lib.echo6_decrypt_password.restype = ctypes.c_int

        # Streaming file encryption
        self._lib.echo6_encrypt_file.argtypes = [
            ctypes.c_char_p,
            ctypes.c_uint32,
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        self._lib.echo6_encrypt_file.restype = ctypes.c_int

        # Streaming file decryption
        self._lib.echo6_decrypt_file.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        self._lib.echo6_decrypt_file.restype = ctypes.c_int

        # Master key derivation (64 bytes)
        self._lib.echo6_derive_key.argtypes = [
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint8),
        ]
        self._lib.echo6_derive_key.restype = ctypes.c_int

        # Encryption using a pre-derived key
        self._lib.echo6_encrypt_key.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self._lib.echo6_encrypt_key.restype = ctypes.c_int

        # Decryption using a pre-derived key
        self._lib.echo6_decrypt_key.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self._lib.echo6_decrypt_key.restype = ctypes.c_int

        # Secure memory wiping
        self._lib.echo6_wipe.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        self._lib.echo6_wipe.restype = None

        # Post-Quantum LWE Key Encapsulation Mechanism (KEM)
        self._lib.echo6_pq_keypair.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint8),
        ]
        self._lib.echo6_pq_keypair.restype = ctypes.c_int

        self._lib.echo6_pq_encaps.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint8),
        ]
        self._lib.echo6_pq_encaps.restype = ctypes.c_int

        self._lib.echo6_pq_decaps.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint8),
        ]
        self._lib.echo6_pq_decaps.restype = ctypes.c_int

        # Key-based file streaming (512-bit master key / Post-Quantum KEM)
        self._lib.echo6_encrypt_file_key.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        self._lib.echo6_encrypt_file_key.restype = ctypes.c_int

        self._lib.echo6_decrypt_file_key.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        self._lib.echo6_decrypt_file_key.restype = ctypes.c_int

    def encrypt(
        self,
        data: BufferLike | str,
        password: str,
        iterations: int = ECHO6_DEFAULT_ITERS,
    ) -> bytes:
        if isinstance(data, str):
            data = data.encode("utf-8")

        in_ptr, in_len = _as_uint8_ptr(data)
        out_buf = ctypes.create_string_buffer(in_len + ECHO6_OVERHEAD)
        out_len = ctypes.c_size_t(0)

        res = self._lib.echo6_encrypt_password(
            password.encode("utf-8"),
            iterations,
            in_ptr,
            in_len,
            ctypes.cast(out_buf, ctypes.POINTER(ctypes.c_uint8)),
            ctypes.byref(out_len),
        )

        if res != ECHO6_OK:
            self._raise_for_code(res)

        return out_buf.raw[: out_len.value]

    def decrypt(self, ciphertext: BufferLike, password: str) -> bytes:
        in_ptr, in_len = _as_uint8_ptr(ciphertext)
        if in_len < ECHO6_OVERHEAD:
            raise Echo6Error("Ciphertext is too short or corrupted.")

        out_buf = ctypes.create_string_buffer(in_len - ECHO6_OVERHEAD)
        out_len = ctypes.c_size_t(0)

        res = self._lib.echo6_decrypt_password(
            password.encode("utf-8"),
            in_ptr,
            in_len,
            ctypes.cast(out_buf, ctypes.POINTER(ctypes.c_uint8)),
            ctypes.byref(out_len),
        )

        if res != ECHO6_OK:
            self._raise_for_code(res)

        return out_buf.raw[: out_len.value]

    def encrypt_file(
        self,
        input_path: str | Path,
        output_path: str | Path,
        password: str,
        iterations: int = ECHO6_DEFAULT_ITERS,
    ) -> None:
        res = self._lib.echo6_encrypt_file(
            password.encode("utf-8"),
            iterations,
            os.fsencode(str(input_path)),
            os.fsencode(str(output_path)),
        )
        if res != ECHO6_OK:
            self._raise_for_code(res)

    def decrypt_file(
        self,
        input_path: str | Path,
        output_path: str | Path,
        password: str,
    ) -> None:
        res = self._lib.echo6_decrypt_file(
            password.encode("utf-8"),
            os.fsencode(str(input_path)),
            os.fsencode(str(output_path)),
        )
        if res != ECHO6_OK:
            self._raise_for_code(res)

    @staticmethod
    def _raise_for_code(code: int) -> None:
        errors = {
            ECHO6_ERR_INVALID_ARG: "Invalid argument passed to the C engine.",
            ECHO6_ERR_WEAK_PASS: "Password is too short (minimum 12 characters required).",
            ECHO6_ERR_BAD_FORMAT: "Invalid or corrupted ECHO6 file format.",
            ECHO6_ERR_AUTH_FAILED: "Authentication failed: wrong password or tampered data.",
            ECHO6_ERR_RNG_FAILED: "System random number generator failed.",
            ECHO6_ERR_IO_FAILED: "Disk read or write error.",
        }
        raise Echo6Error(errors.get(code, f"Internal ECHO6 error (code {code})."))

    def derive_key(
        self,
        password: str,
        salt: BufferLike | None = None,
        iterations: int = ECHO6_DEFAULT_ITERS,
    ) -> tuple[ctypes.Array, bytes]:
        """Derives a mutable 64-byte master key (wipeable via wipe_key) and returns (key_buf, salt)."""
        if salt is not None:
            salt_ptr, salt_len = _as_uint8_ptr(salt)
            if salt_len != 16:
                raise Echo6Error("Salt must be exactly 16 bytes.")
        else:
            salt_ptr = None

        out_salt = (ctypes.c_uint8 * 16)()
        master_key = (ctypes.c_uint8 * 64)()

        res = self._lib.echo6_derive_key(
            password.encode("utf-8"),
            salt_ptr,
            iterations,
            out_salt,
            master_key,
        )
        if res != ECHO6_OK:
            self._raise_for_code(res)

        return master_key, bytes(out_salt)

    def encrypt_with_key(self, data: BufferLike | str, master_key: ctypes.Array) -> bytes:
        if isinstance(data, str):
            data = data.encode("utf-8")

        in_ptr, in_len = _as_uint8_ptr(data)
        out_buf = ctypes.create_string_buffer(in_len + ECHO6_KEY_OVERHEAD)
        out_len = ctypes.c_size_t(0)

        res = self._lib.echo6_encrypt_key(
            master_key,
            in_ptr,
            in_len,
            ctypes.cast(out_buf, ctypes.POINTER(ctypes.c_uint8)),
            ctypes.byref(out_len),
        )
        if res != ECHO6_OK:
            self._raise_for_code(res)

        return out_buf.raw[: out_len.value]

    def decrypt_with_key(self, ciphertext: BufferLike, master_key: ctypes.Array) -> bytes:
        in_ptr, in_len = _as_uint8_ptr(ciphertext)
        if in_len < ECHO6_KEY_OVERHEAD:
            raise Echo6Error("Ciphertext is too short or corrupted.")

        out_buf = ctypes.create_string_buffer(in_len - ECHO6_KEY_OVERHEAD)
        out_len = ctypes.c_size_t(0)

        res = self._lib.echo6_decrypt_key(
            master_key,
            in_ptr,
            in_len,
            ctypes.cast(out_buf, ctypes.POINTER(ctypes.c_uint8)),
            ctypes.byref(out_len),
        )
        if res != ECHO6_OK:
            self._raise_for_code(res)

        return out_buf.raw[: out_len.value]

    def wipe_key(self, master_key: ctypes.Array) -> None:
        """Wipes the master key from RAM upon session closure."""
        self._lib.echo6_wipe(master_key, ctypes.sizeof(master_key))

    def pq_keypair(self) -> tuple[bytes, ctypes.Array]:
        """Generates a Post-Quantum LWE keypair: (public_key_bytes, wipeable_secret_key_buf)."""
        pk = (ctypes.c_uint8 * ECHO6_PQ_PK_BYTES)()
        sk = (ctypes.c_uint8 * ECHO6_PQ_SK_BYTES)()
        res = self._lib.echo6_pq_keypair(pk, sk)
        if res != ECHO6_OK:
            self._raise_for_code(res)
        return bytes(pk), sk

    def pq_encapsulate(self, peer_public_key: BufferLike) -> tuple[bytes, ctypes.Array]:
        """Encapsulates a 512-bit ECHO6 master key for peer_public_key: returns (ciphertext_bytes, master_key_buf)."""
        pk_ptr, pk_len = _as_uint8_ptr(peer_public_key)
        if pk_len != ECHO6_PQ_PK_BYTES:
            raise Echo6Error("Invalid Post-Quantum public key length.")
        ct = (ctypes.c_uint8 * ECHO6_PQ_CT_BYTES)()
        master_key = (ctypes.c_uint8 * 64)()
        res = self._lib.echo6_pq_encaps(
            pk_ptr,
            ct,
            master_key,
        )
        if res != ECHO6_OK:
            self._raise_for_code(res)
        return bytes(ct), master_key

    def pq_decapsulate(self, secret_key: ctypes.Array, pq_ciphertext: BufferLike) -> ctypes.Array:
        """Decapsulates the 512-bit ECHO6 master key using secret_key and pq_ciphertext."""
        ct_ptr, ct_len = _as_uint8_ptr(pq_ciphertext)
        if ct_len != ECHO6_PQ_CT_BYTES:
            raise Echo6Error("Invalid Post-Quantum ciphertext length.")
        master_key = (ctypes.c_uint8 * 64)()
        res = self._lib.echo6_pq_decaps(
            secret_key,
            ct_ptr,
            master_key,
        )
        if res != ECHO6_OK:
            self._raise_for_code(res)
        return master_key

    def encrypt_file_with_key(
        self,
        input_path: str | Path,
        output_path: str | Path,
        master_key: ctypes.Array,
    ) -> None:
        """Encrypts a file via 1 MB streaming chunks using a 512-bit master key (e.g., from PQ KEM)."""
        res = self._lib.echo6_encrypt_file_key(
            master_key,
            os.fsencode(str(input_path)),
            os.fsencode(str(output_path)),
        )
        if res != ECHO6_OK:
            self._raise_for_code(res)

    def decrypt_file_with_key(
        self,
        input_path: str | Path,
        output_path: str | Path,
        master_key: ctypes.Array,
    ) -> None:
        """Decrypts and verifies a key-encrypted file via 1 MB streaming chunks."""
        res = self._lib.echo6_decrypt_file_key(
            master_key,
            os.fsencode(str(input_path)),
            os.fsencode(str(output_path)),
        )
        if res != ECHO6_OK:
            self._raise_for_code(res)