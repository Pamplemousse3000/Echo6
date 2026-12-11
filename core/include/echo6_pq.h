#ifndef ECHO6_PQ_H
#define ECHO6_PQ_H

#include <stdint.h>
#include <stddef.h>
#include "echo6_aead.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Matrix LWE parameters (Frodo-640 class: N=640, N_BAR=8, Q=65536) */
#define ECHO6_PQ_N          640
#define ECHO6_PQ_NBAR       8
#define ECHO6_PQ_SEED_BYTES 32
#define ECHO6_PQ_MU_BYTES   32

/* Binary object sizes in bytes */
#define ECHO6_PQ_PK_BYTES   (ECHO6_PQ_SEED_BYTES + 2 * ECHO6_PQ_N * ECHO6_PQ_NBAR) /* 10,272 bytes */
#define ECHO6_PQ_CT_BYTES   (2 * ECHO6_PQ_NBAR * ECHO6_PQ_N + 2 * ECHO6_PQ_NBAR * ECHO6_PQ_NBAR) /* 10,368 bytes */
#define ECHO6_PQ_SK_BYTES   (ECHO6_PQ_MU_BYTES + ECHO6_PQ_PK_BYTES + 2 * ECHO6_PQ_N * ECHO6_PQ_NBAR + 32) /* 20,576 bytes */

/**
 * Generates a Post-Quantum LWE keypair (Public key: 10,272 B, Secret key: 20,576 B).
 */
ECHO6_API int echo6_pq_keypair(
    uint8_t pk[ECHO6_PQ_PK_BYTES],
    uint8_t sk[ECHO6_PQ_SK_BYTES]
);

/**
 * Encapsulates a 64-byte (512-bit) ECHO6 master key using a recipient's public key.
 * Outputs `ct` (to transmit to the recipient) and `out_master_key` (for `echo6_encrypt_key`).
 */
ECHO6_API int echo6_pq_encaps(
    const uint8_t pk[ECHO6_PQ_PK_BYTES],
    uint8_t ct[ECHO6_PQ_CT_BYTES],
    uint8_t out_master_key[ECHO6_MASTER_KEY_SIZE]
);

/**
 * Decapsulates the 64-byte ECHO6 master key from `ct` using the secret key `sk`.
 * Uses constant-time Fujisaki-Okamoto implicit rejection (experimental Fujisaki-Okamoto CCA2-style implicit rejection).
 */
ECHO6_API int echo6_pq_decaps(
    const uint8_t sk[ECHO6_PQ_SK_BYTES],
    const uint8_t ct[ECHO6_PQ_CT_BYTES],
    uint8_t out_master_key[ECHO6_MASTER_KEY_SIZE]
);

#ifdef __cplusplus
}
#endif

#endif /* ECHO6_PQ_H */