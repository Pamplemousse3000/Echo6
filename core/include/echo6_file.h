#ifndef ECHO6_FILE_H
#define ECHO6_FILE_H

#include "echo6_aead.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ECHO6_FILE_CHUNK_SIZE (1024 * 1024) /* 1 MB per chunk */
#define ECHO6_ERR_IO_FAILED   -6

/**
 * Encrypts an entire file in streaming mode (RAM footprint ~2 MB).
 */
ECHO6_API int echo6_encrypt_file(
    const char *password,
    uint32_t iterations,
    const char *input_path,
    const char *output_path
);

/**
 * Decrypts an entire file in streaming mode with per-chunk HMAC verification.
 * Automatically deletes `output_path` upon authentication failure.
 */
ECHO6_API int echo6_decrypt_file(
    const char *password,
    const char *input_path,
    const char *output_path
);

/**
 * Encrypts a file using a pre-derived 64-byte (512-bit) master key (e.g., from PQ KEM or session).
 * Uses 1 MB streaming chunks with per-chunk HMAC-SHA256 authentication and anti-truncation.
 */
ECHO6_API int echo6_encrypt_file_key(
    const uint8_t master_key[ECHO6_MASTER_KEY_SIZE],
    const char *input_path,
    const char *output_path
);

/**
 * Decrypts and verifies a file encrypted with `echo6_encrypt_file_key`.
 * Deletes the partial output file immediately if any chunk fails authentication.
 */
ECHO6_API int echo6_decrypt_file_key(
    const uint8_t master_key[ECHO6_MASTER_KEY_SIZE],
    const char *input_path,
    const char *output_path
);

#ifdef __cplusplus
}
#endif

#endif /* ECHO6_FILE_H */