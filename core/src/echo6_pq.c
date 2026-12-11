#include "echo6_pq.h"
#include "echo6.h"
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
  #include <windows.h>
  #include <bcrypt.h>
#else
  #include <fcntl.h>
  #include <unistd.h>
#endif

static int pq_random_bytes(uint8_t *buf, size_t len) {
#ifdef _WIN32
    return (BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) ? 0 : -1;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t total = 0;
    while (total < len) {
        ssize_t r = read(fd, buf + total, len - total);
        if (r <= 0) { close(fd); return -1; }
        total += (size_t)r;
    }
    close(fd);
    return 0;
#endif
}

/* Deterministic centered binomial sampler (CBD eta=6, variance 3.0) from seed */
static int sample_noise(uint16_t *out, size_t count, const uint8_t seed[32], uint64_t domain_id) {
    size_t byte_len = count * 2;
    uint8_t *rnd = (uint8_t *)calloc(byte_len, 1);
    uint8_t *zeros = (uint8_t *)calloc(byte_len, 1);
    if (!rnd || !zeros) {
        free(rnd);
        free(zeros);
        return ECHO6_ERR_INVALID_ARG;
    }

    uint8_t nonce[8] = {0};
    for (int i = 0; i < 8; i++) nonce[i] = (uint8_t)((domain_id >> (8 * i)) & 0xFF);

    echo6_xor_stream(seed, 1, nonce, zeros, rnd, byte_len);

    for (size_t i = 0; i < count; i++) {
        uint16_t v = (uint16_t)rnd[2 * i] | ((uint16_t)rnd[2 * i + 1] << 8);
        int16_t a = 0, b = 0;
        for (int bit = 0; bit < 6; bit++) {
            a += (v >> bit) & 1;
            b += (v >> (bit + 6)) & 1;
        }
        out[i] = (uint16_t)(a - b);
    }
    echo6_wipe(rnd, byte_len);
    free(rnd);
    free(zeros);
    return ECHO6_OK;
}

/* Generates a single row of matrix A (640 16-bit words) on-the-fly via ECHO6 AVX2 */
static void gen_A_row(uint16_t row[ECHO6_PQ_N], const uint8_t seed_A[32], uint16_t row_idx) {
    uint8_t zeros[ECHO6_PQ_N * 2] = {0};
    uint8_t nonce[8] = {0};
    nonce[0] = (uint8_t)(row_idx & 0xFF);
    nonce[1] = (uint8_t)((row_idx >> 8) & 0xFF);
    nonce[7] = 0xAA; /* Matrix A domain separator */
    echo6_xor_stream(seed_A, 1, nonce, zeros, (uint8_t *)row, sizeof(zeros));
}

/* B = A * S + E  (A: 640x640, S: 640x8, E: 640x8) */
static void mul_add_AS_plus_E(uint16_t B[ECHO6_PQ_N * ECHO6_PQ_NBAR],
                              const uint8_t seed_A[32],
                              const uint16_t S[ECHO6_PQ_N * ECHO6_PQ_NBAR],
                              const uint16_t E[ECHO6_PQ_N * ECHO6_PQ_NBAR]) {
    uint16_t A_row[ECHO6_PQ_N];
    for (int i = 0; i < ECHO6_PQ_N; i++) {
        gen_A_row(A_row, seed_A, (uint16_t)i);
        for (int k = 0; k < ECHO6_PQ_NBAR; k++) {
            uint32_t sum = E[i * ECHO6_PQ_NBAR + k];
            for (int j = 0; j < ECHO6_PQ_N; j++) {
                sum += (uint32_t)A_row[j] * (uint32_t)S[j * ECHO6_PQ_NBAR + k];
            }
            B[i * ECHO6_PQ_NBAR + k] = (uint16_t)sum;
        }
    }
    echo6_wipe(A_row, sizeof(A_row));
}

/* U = S' * A + E'  (S': 8x640, A: 640x640, E': 8x640) */
static void mul_add_SpA_plus_Ep(uint16_t U[ECHO6_PQ_NBAR * ECHO6_PQ_N],
                                const uint16_t Sp[ECHO6_PQ_NBAR * ECHO6_PQ_N],
                                const uint8_t seed_A[32],
                                const uint16_t Ep[ECHO6_PQ_NBAR * ECHO6_PQ_N]) {
    memcpy(U, Ep, ECHO6_PQ_NBAR * ECHO6_PQ_N * sizeof(uint16_t));
    uint16_t A_row[ECHO6_PQ_N];
    for (int j = 0; j < ECHO6_PQ_N; j++) {
        gen_A_row(A_row, seed_A, (uint16_t)j);
        for (int i = 0; i < ECHO6_PQ_NBAR; i++) {
            uint16_t sp_val = Sp[i * ECHO6_PQ_N + j];
            for (int k = 0; k < ECHO6_PQ_N; k++) {
                U[i * ECHO6_PQ_N + k] = (uint16_t)((uint32_t)U[i * ECHO6_PQ_N + k] + ((uint32_t)sp_val * (uint32_t)A_row[k]));
            }
        }
    }
    echo6_wipe(A_row, sizeof(A_row));
}

/* V = S' * B + E''  (S': 8x640, B: 640x8, E'': 8x8) */
static void mul_add_SpB_plus_Epp(uint16_t V[ECHO6_PQ_NBAR * ECHO6_PQ_NBAR],
                                 const uint16_t Sp[ECHO6_PQ_NBAR * ECHO6_PQ_N],
                                 const uint16_t B[ECHO6_PQ_N * ECHO6_PQ_NBAR],
                                 const uint16_t Epp[ECHO6_PQ_NBAR * ECHO6_PQ_NBAR]) {
    for (int i = 0; i < ECHO6_PQ_NBAR; i++) {
        for (int k = 0; k < ECHO6_PQ_NBAR; k++) {
            uint32_t sum = Epp[i * ECHO6_PQ_NBAR + k];
            for (int j = 0; j < ECHO6_PQ_N; j++) {
                sum += (uint32_t)Sp[i * ECHO6_PQ_N + j] * (uint32_t)B[j * ECHO6_PQ_NBAR + k];
            }
            V[i * ECHO6_PQ_NBAR + k] = (uint16_t)sum;
        }
    }
}

/* Encodes 256 bits (32 bytes) into 64 16-bit words (4 bits per coefficient) */
static void encode_mu(uint16_t out[64], const uint8_t mu[32]) {
    for (int i = 0; i < 64; i++) {
        uint8_t nibble = (mu[i / 2] >> ((i % 2) * 4)) & 0x0F;
        out[i] = (uint16_t)nibble << 12; /* Scale by 2^12 (q / 16) */
    }
}

/* Decodes 64 16-bit words back into 32 bytes with nearest-integer rounding */
static void decode_mu(uint8_t mu[32], const uint16_t in[64]) {
    memset(mu, 0, 32);
    for (int i = 0; i < 64; i++) {
        uint16_t rounded = (uint16_t)((in[i] + (1U << 11)) >> 12) & 0x0F;
        mu[i / 2] |= (uint8_t)(rounded << ((i % 2) * 4));
    }
}

/* Deterministically derives (seed_SE, k_bar) from (pk_hash || mu) via ECHO6 */
static void derive_fo_coins(const uint8_t pk_hash[32], const uint8_t mu[32],
                            uint8_t seed_SE[32], uint8_t k_bar[32]) {
    uint8_t buf[64] = {0};
    uint8_t out[64] = {0};
    uint8_t nonce[8] = {'F', 'O', '-', 'C', 'O', 'I', 'N', 'S'};
    memcpy(buf, mu, 32);
    echo6_xor_stream(pk_hash, 1, nonce, buf, out, 64);
    memcpy(seed_SE, out, 32);
    memcpy(k_bar, out + 32, 32);
    echo6_wipe(out, sizeof(out));
}

/* Fast 32-byte public key fingerprint */
static void hash_pk(const uint8_t pk[ECHO6_PQ_PK_BYTES], uint8_t out_hash[32]) {
    uint8_t state[32] = {0x45, 0x43, 0x48, 0x4F, 0x36, 0x50, 0x51, 0x01};
    uint8_t block[64];
    for (size_t offset = 0; offset < ECHO6_PQ_PK_BYTES; offset += 32) {
        size_t chunk = (ECHO6_PQ_PK_BYTES - offset >= 32) ? 32 : (ECHO6_PQ_PK_BYTES - offset);
        uint8_t key_in[32] = {0};
        memcpy(key_in, pk + offset, chunk);
        uint8_t nonce[8] = {0};
        echo6_block(key_in, (uint64_t)offset, nonce, block);
        for (int i = 0; i < 32; i++) state[i] ^= block[i];
    }
    memcpy(out_hash, state, 32);
}

/* Derives the final 512-bit (64-byte) master key */
static void derive_final_master_key(const uint8_t k_bar[32],
                                    const uint8_t ct[ECHO6_PQ_CT_BYTES],
                                    uint8_t out_master_key[ECHO6_MASTER_KEY_SIZE]) {
    uint8_t ct_digest[32] = {0};
    uint8_t block[64];
    for (size_t offset = 0; offset < ECHO6_PQ_CT_BYTES; offset += 32) {
        size_t chunk = (ECHO6_PQ_CT_BYTES - offset >= 32) ? 32 : (ECHO6_PQ_CT_BYTES - offset);
        uint8_t key_in[32] = {0};
        memcpy(key_in, ct + offset, chunk);
        uint8_t nonce[8] = {0xFF};
        echo6_block(key_in, (uint64_t)offset, nonce, block);
        for (int i = 0; i < 32; i++) ct_digest[i] ^= block[i];
    }
    uint8_t nonce_final[8] = {'E', 'C', 'H', 'O', '6', 'M', 'K', '!'};
    uint8_t input64[64];
    memcpy(input64, ct_digest, 32);
    memcpy(input64 + 32, ct_digest, 32);
    echo6_xor_stream(k_bar, 1, nonce_final, input64, out_master_key, ECHO6_MASTER_KEY_SIZE);
}

/* Internal deterministic encapsulation (used by encaps and FO re-encryption in decaps) */
static int pq_encaps_deterministic(const uint8_t pk[ECHO6_PQ_PK_BYTES],
                                   const uint8_t mu[32],
                                   const uint8_t pk_hash[32],
                                   uint8_t ct[ECHO6_PQ_CT_BYTES],
                                   uint8_t k_bar[32]) {
    size_t mat_bytes = ECHO6_PQ_NBAR * ECHO6_PQ_N * sizeof(uint16_t);
    uint16_t *Sp = (uint16_t *)malloc(mat_bytes);
    uint16_t *Ep = (uint16_t *)malloc(mat_bytes);
    if (!Sp || !Ep) {
        free(Sp);
        free(Ep);
        return ECHO6_ERR_INVALID_ARG;
    }

    uint8_t seed_SE[32];
    derive_fo_coins(pk_hash, mu, seed_SE, k_bar);

    const uint8_t *seed_A = pk;
    const uint16_t *B = (const uint16_t *)(pk + ECHO6_PQ_SEED_BYTES);

    uint16_t Epp[ECHO6_PQ_NBAR * ECHO6_PQ_NBAR];
    uint16_t encoded_mu[64];

    if (sample_noise(Sp,  ECHO6_PQ_NBAR * ECHO6_PQ_N, seed_SE, 1) != ECHO6_OK ||
        sample_noise(Ep,  ECHO6_PQ_NBAR * ECHO6_PQ_N, seed_SE, 2) != ECHO6_OK ||
        sample_noise(Epp, ECHO6_PQ_NBAR * ECHO6_PQ_NBAR, seed_SE, 3) != ECHO6_OK) {
        echo6_wipe(seed_SE, sizeof(seed_SE));
        echo6_wipe(Sp, mat_bytes);
        echo6_wipe(Ep, mat_bytes);
        echo6_wipe(Epp, sizeof(Epp));
        free(Sp);
        free(Ep);
        return ECHO6_ERR_INVALID_ARG;
    }

    uint16_t *U = (uint16_t *)ct;
    uint16_t *V = (uint16_t *)(ct + 2 * ECHO6_PQ_NBAR * ECHO6_PQ_N);

    mul_add_SpA_plus_Ep(U, Sp, seed_A, Ep);
    mul_add_SpB_plus_Epp(V, Sp, B, Epp);
    encode_mu(encoded_mu, mu);

    for (int i = 0; i < 64; i++) V[i] += encoded_mu[i];

    echo6_wipe(seed_SE, sizeof(seed_SE));
    echo6_wipe(encoded_mu, sizeof(encoded_mu));
    echo6_wipe(Sp, mat_bytes);
    echo6_wipe(Ep, mat_bytes);
    echo6_wipe(Epp, sizeof(Epp));
    free(Sp);
    free(Ep);
    return ECHO6_OK;
}

ECHO6_API int echo6_pq_keypair(uint8_t pk[ECHO6_PQ_PK_BYTES], uint8_t sk[ECHO6_PQ_SK_BYTES]) {
    if (!pk || !sk) return ECHO6_ERR_INVALID_ARG;

    size_t mat_bytes = ECHO6_PQ_N * ECHO6_PQ_NBAR * sizeof(uint16_t);
    uint16_t *S = (uint16_t *)malloc(mat_bytes);
    uint16_t *E = (uint16_t *)malloc(mat_bytes);
    if (!S || !E) {
        free(S);
        free(E);
        return ECHO6_ERR_INVALID_ARG;
    }

    uint8_t s_reject[32], seed_SE[32];
    if (pq_random_bytes(s_reject, 32) != 0 ||
        pq_random_bytes(pk, ECHO6_PQ_SEED_BYTES) != 0 ||
        pq_random_bytes(seed_SE, 32) != 0) {
        echo6_wipe(s_reject, sizeof(s_reject));
        echo6_wipe(seed_SE, sizeof(seed_SE));
        free(S);
        free(E);
        return ECHO6_ERR_RNG_FAILED;
    }

    if (sample_noise(S, ECHO6_PQ_N * ECHO6_PQ_NBAR, seed_SE, 10) != ECHO6_OK ||
        sample_noise(E, ECHO6_PQ_N * ECHO6_PQ_NBAR, seed_SE, 11) != ECHO6_OK) {
        echo6_wipe(seed_SE, sizeof(seed_SE));
        echo6_wipe(s_reject, sizeof(s_reject));
        echo6_wipe(S, mat_bytes);
        echo6_wipe(E, mat_bytes);
        free(S);
        free(E);
        return ECHO6_ERR_INVALID_ARG;
    }

    uint16_t *B = (uint16_t *)(pk + ECHO6_PQ_SEED_BYTES);
    mul_add_AS_plus_E(B, pk, S, E);

    /* Build SK: s_reject (32B) || pk (10272B) || S (10240B) || pk_hash (32B) */
    uint8_t *p = sk;
    memcpy(p, s_reject, 32); p += 32;
    memcpy(p, pk, ECHO6_PQ_PK_BYTES); p += ECHO6_PQ_PK_BYTES;
    memcpy(p, S, 2 * ECHO6_PQ_N * ECHO6_PQ_NBAR); p += 2 * ECHO6_PQ_N * ECHO6_PQ_NBAR;
    hash_pk(pk, p);

    echo6_wipe(seed_SE, sizeof(seed_SE));
    echo6_wipe(s_reject, sizeof(s_reject));
    echo6_wipe(S, mat_bytes);
    echo6_wipe(E, mat_bytes);
    free(S);
    free(E);
    return ECHO6_OK;
}

ECHO6_API int echo6_pq_encaps(const uint8_t pk[ECHO6_PQ_PK_BYTES],
                              uint8_t ct[ECHO6_PQ_CT_BYTES],
                              uint8_t out_master_key[ECHO6_MASTER_KEY_SIZE]) {
    if (!pk || !ct || !out_master_key) return ECHO6_ERR_INVALID_ARG;

    uint8_t mu[32], pk_hash[32], k_bar[32];
    if (pq_random_bytes(mu, 32) != 0) return ECHO6_ERR_RNG_FAILED;

    hash_pk(pk, pk_hash);
    int res = pq_encaps_deterministic(pk, mu, pk_hash, ct, k_bar);
    if (res != ECHO6_OK) {
        echo6_wipe(mu, sizeof(mu));
        echo6_wipe(k_bar, sizeof(k_bar));
        return res;
    }

    derive_final_master_key(k_bar, ct, out_master_key);

    echo6_wipe(mu, sizeof(mu));
    echo6_wipe(k_bar, sizeof(k_bar));
    return ECHO6_OK;
}

ECHO6_API int echo6_pq_decaps(const uint8_t sk[ECHO6_PQ_SK_BYTES],
                              const uint8_t ct[ECHO6_PQ_CT_BYTES],
                              uint8_t out_master_key[ECHO6_MASTER_KEY_SIZE]) {
    if (!sk || !ct || !out_master_key) return ECHO6_ERR_INVALID_ARG;

    uint8_t *ct_prime = (uint8_t *)malloc(ECHO6_PQ_CT_BYTES);
    if (!ct_prime) return ECHO6_ERR_INVALID_ARG;

    const uint8_t *s_reject = sk;
    const uint8_t *pk       = sk + 32;
    const uint16_t *S       = (const uint16_t *)(sk + 32 + ECHO6_PQ_PK_BYTES);
    const uint8_t *pk_hash  = sk + 32 + ECHO6_PQ_PK_BYTES + 2 * ECHO6_PQ_N * ECHO6_PQ_NBAR;

    const uint16_t *U = (const uint16_t *)ct;
    const uint16_t *V = (const uint16_t *)(ct + 2 * ECHO6_PQ_NBAR * ECHO6_PQ_N);

    /* M = V - U * S */
    uint16_t M[ECHO6_PQ_NBAR * ECHO6_PQ_NBAR];
    for (int i = 0; i < ECHO6_PQ_NBAR; i++) {
        for (int k = 0; k < ECHO6_PQ_NBAR; k++) {
            uint32_t sum = 0;
            for (int j = 0; j < ECHO6_PQ_N; j++) {
                sum += (uint32_t)U[i * ECHO6_PQ_N + j] * (uint32_t)S[j * ECHO6_PQ_NBAR + k];
            }
            M[i * ECHO6_PQ_NBAR + k] = V[i * ECHO6_PQ_NBAR + k] - (uint16_t)sum;
        }
    }

    uint8_t mu_prime[32], k_bar_prime[32];
    decode_mu(mu_prime, M);

    /* Constant-time Fujisaki-Okamoto verification (full re-encryption) */
    int res = pq_encaps_deterministic(pk, mu_prime, pk_hash, ct_prime, k_bar_prime);
    if (res != ECHO6_OK) {
        echo6_wipe(M, sizeof(M));
        echo6_wipe(mu_prime, sizeof(mu_prime));
        echo6_wipe(k_bar_prime, sizeof(k_bar_prime));
        echo6_wipe(ct_prime, ECHO6_PQ_CT_BYTES);
        free(ct_prime);
        return res;
    }

    int diff = echo6_ct_memcmp(ct, ct_prime, ECHO6_PQ_CT_BYTES);
    uint8_t mask = (uint8_t)(-(int)(diff == 0)); /* 0xFF if valid, 0x00 if tampered */

    uint8_t selected_k[32];
    for (int i = 0; i < 32; i++) {
        selected_k[i] = (k_bar_prime[i] & mask) | (s_reject[i] & ~mask);
    }

    derive_final_master_key(selected_k, ct, out_master_key);

    echo6_wipe(M, sizeof(M));
    echo6_wipe(mu_prime, sizeof(mu_prime));
    echo6_wipe(k_bar_prime, sizeof(k_bar_prime));
    echo6_wipe(selected_k, sizeof(selected_k));
    echo6_wipe(ct_prime, ECHO6_PQ_CT_BYTES);
    free(ct_prime);
    return ECHO6_OK;
}