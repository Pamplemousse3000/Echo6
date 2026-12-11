#ifndef ECHO6_AEAD_H
#define ECHO6_AEAD_H

#include "echo6.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ECHO6_SALT_SIZE       16   /* 128 bits */
#define ECHO6_TAG_SIZE        32   /* 256 bits (HMAC-SHA256) */
#define ECHO6_MIN_PASS_LEN    12   /* Minimum password length enforced in the core */
#define ECHO6_DEFAULT_ITERS   200000
#define ECHO6_MIN_ITERS       10000
#define ECHO6_MAX_ITERS       5000000

/* ECHO6 v1 binary container format:
 * [0..5]       : Magic "ECHO6\x01" (6 bytes)
 * [6..9]       : PBKDF2 iterations uint32_t LE (4 bytes)
 * [10..25]     : Random salt (16 bytes)
 * [26..33]     : Random nonce (8 bytes)
 * [34..34+N-1] : Ciphertext (N bytes)
 * [34+N..65+N] : HMAC-SHA256 tag (32 bytes)
 */
#define ECHO6_HEADER_SIZE     34
#define ECHO6_OVERHEAD        (ECHO6_HEADER_SIZE + ECHO6_TAG_SIZE) /* 66 bytes */

/* Explicit return codes */
#define ECHO6_OK              0
#define ECHO6_ERR_INVALID_ARG -1
#define ECHO6_ERR_WEAK_PASS   -2
#define ECHO6_ERR_BAD_FORMAT  -3
#define ECHO6_ERR_AUTH_FAILED -4
#define ECHO6_ERR_RNG_FAILED  -5

/* Note: Session/key mode uses a 64-bit random nonce; rotate master keys every <= 2^20 (1M) messages to keep collision probability < 10^-7. */
#define ECHO6_MASTER_KEY_SIZE 64   /* 512 bits: 32B encryption + 32B HMAC */
#define ECHO6_KEY_HEADER_SIZE 14   /* Magic "ECHO6K\x01" (6B) + Nonce (8B) */
#define ECHO6_KEY_OVERHEAD    (ECHO6_KEY_HEADER_SIZE + ECHO6_TAG_SIZE) /* 46 bytes */


/**
 * Strict constant-time comparison (returns 0 if identical, -1 otherwise).
 */
ECHO6_API int echo6_ct_memcmp(const void *a, const void *b, size_t len);

/**
 * Standalone SHA-256 and HMAC-SHA256.
 */
ECHO6_API void echo6_sha256(const uint8_t *data, size_t len, uint8_t digest[32]);
ECHO6_API void echo6_hmac_sha256(
    const uint8_t *key, size_t key_len,
    const uint8_t *data, size_t data_len,
    uint8_t mac[32]
);

/**
 * PBKDF2-HMAC-SHA256 to derive a master key (e.g., 64 bytes = 512 bits).
 */
ECHO6_API void echo6_pbkdf2_sha256(
    const uint8_t *password, size_t pass_len,
    const uint8_t *salt, size_t salt_len,
    uint32_t iterations,
    uint8_t *out_key, size_t out_len
);

/**
 * Complete authenticated encryption (Encrypt-then-MAC) using a password.
 * The `out` buffer must be at least `in_len + ECHO6_OVERHEAD` bytes.
 * `out_len` receives the total number of bytes written (`in_len + 66`).
 */
ECHO6_API int echo6_encrypt_password(
    const char *password,
    uint32_t iterations,
    const uint8_t *in, size_t in_len,
    uint8_t *out, size_t *out_len
);

/**
 * Complete authenticated decryption (anti-oracle: decrypts everything before verification).
 * The `out` buffer must be at least `in_len - ECHO6_OVERHEAD` bytes.
 * Upon authentication failure, `out` is zeroed out before returning.
 */
ECHO6_API int echo6_decrypt_password(
    const char *password,
    const uint8_t *in, size_t in_len,
    uint8_t *out, size_t *out_len
);

/**
 * Derives a 64-byte (512-bit) master key from a password and a 16-byte salt.
 * If `salt` is NULL, a random salt is generated and written to `out_salt` (if non-NULL).
 */
ECHO6_API int echo6_derive_key(
    const char *password,
    const uint8_t *salt,
    uint32_t iterations,
    uint8_t out_salt[ECHO6_SALT_SIZE],
    uint8_t out_master_key[ECHO6_MASTER_KEY_SIZE]
);

/**
 * Ultra-fast AEAD encryption using a pre-derived master key (without PBKDF2).
 * `out` must be at least `in_len + ECHO6_KEY_OVERHEAD` (46 bytes).
 */
ECHO6_API int echo6_encrypt_key(
    const uint8_t master_key[ECHO6_MASTER_KEY_SIZE],
    const uint8_t *in, size_t in_len,
    uint8_t *out, size_t *out_len
);

/**
 * Ultra-fast AEAD decryption using a pre-derived master key (anti-oracle).
 * `out` must be at least `in_len - ECHO6_KEY_OVERHEAD`.
 */
ECHO6_API int echo6_decrypt_key(
    const uint8_t master_key[ECHO6_MASTER_KEY_SIZE],
    const uint8_t *in, size_t in_len,
    uint8_t *out, size_t *out_len
);


#ifdef __cplusplus
}
#endif

#endif /* ECHO6_AEAD_H */