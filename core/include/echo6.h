#ifndef ECHO6_H
#define ECHO6_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
  #define ECHO6_API __declspec(dllexport)
#else
  #define ECHO6_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define ECHO6_KEY_SIZE   32  /* 256 bits */
#define ECHO6_NONCE_SIZE 8   /* 64 bits */
#define ECHO6_BLOCK_SIZE 64  /* 512 bits */
#define ECHO6_ROUNDS     20

/**
 * Generates a 512-bit (64-byte) keystream block from the key (32 bytes),
 * counter (64 bits), and nonce (8 bytes).
 */
ECHO6_API void echo6_block(
    const uint8_t key[ECHO6_KEY_SIZE],
    uint64_t counter,
    const uint8_t nonce[ECHO6_NONCE_SIZE],
    uint8_t out[ECHO6_BLOCK_SIZE]
);

/**
 * Encrypts or decrypts an entire buffer in counter mode (XOR).
 */
ECHO6_API void echo6_xor_stream(
    const uint8_t key[ECHO6_KEY_SIZE],
    uint64_t initial_counter,
    const uint8_t nonce[ECHO6_NONCE_SIZE],
    const uint8_t *in,
    uint8_t *out,
    size_t len
);

/**
 * Securely wipes a sensitive memory region (prevents compiler optimization).
 */
ECHO6_API void echo6_wipe(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* ECHO6_H */