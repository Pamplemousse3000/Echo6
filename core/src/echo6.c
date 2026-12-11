#include "echo6.h"
#include <string.h>

#if defined(__AVX2__)
  #include <immintrin.h>
#endif

static inline uint32_t rotl32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

static inline uint32_t load32_le(const uint8_t src[4]) {
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

static inline void store32_le(uint8_t dst[4], uint32_t w) {
    dst[0] = (uint8_t)(w & 0xFF);
    dst[1] = (uint8_t)((w >> 8) & 0xFF);
    dst[2] = (uint8_t)((w >> 16) & 0xFF);
    dst[3] = (uint8_t)((w >> 24) & 0xFF);
}

static inline void quarter_round(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d) {
    *a += *b; *d ^= *a; *d = rotl32(*d, 16);
    *c += *d; *b ^= *c; *b = rotl32(*b, 12);
    *a += *b; *d ^= *a; *d = rotl32(*d, 8);
    *c += *d; *b ^= *c; *b = rotl32(*b, 7);
}

#ifdef _WIN32
  #include <windows.h>
#endif

ECHO6_API void echo6_wipe(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
#ifdef _WIN32
    SecureZeroMemory(ptr, len);
#elif defined(__GLIBC__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    explicit_bzero(ptr, len);
#else
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
#endif
}

/* Internal single-block engine (without internal wipe to enable pipelining) */
static inline void echo6_block_core(
    const uint32_t key_words[8],
    uint64_t counter,
    uint32_t nonce0,
    uint32_t nonce1,
    uint8_t out[ECHO6_BLOCK_SIZE],
    uint32_t state[16]
) {
    static const uint32_t CONSTANTS[4] = {
        0x4f484345U, 0x3231352dU, 0x2d32562dU, 0x45524f43U
    };

    uint32_t init_state[16];
    init_state[0]  = CONSTANTS[0];
    init_state[1]  = CONSTANTS[1];
    init_state[2]  = CONSTANTS[2];
    init_state[3]  = CONSTANTS[3];
    for (int i = 0; i < 8; i++) init_state[4 + i] = key_words[i];
    init_state[12] = (uint32_t)(counter & 0xFFFFFFFFULL);
    init_state[13] = (uint32_t)((counter >> 32) & 0xFFFFFFFFULL);
    init_state[14] = nonce0;
    init_state[15] = nonce1;

    memcpy(state, init_state, sizeof(init_state));

    for (int i = 0; i < (ECHO6_ROUNDS / 2); i++) {
        quarter_round(&state[0], &state[4], &state[8],  &state[12]);
        quarter_round(&state[1], &state[5], &state[9],  &state[13]);
        quarter_round(&state[2], &state[6], &state[10], &state[14]);
        quarter_round(&state[3], &state[7], &state[11], &state[15]);

        quarter_round(&state[0], &state[5], &state[10], &state[15]);
        quarter_round(&state[1], &state[6], &state[11], &state[12]);
        quarter_round(&state[2], &state[7], &state[8],  &state[13]);
        quarter_round(&state[3], &state[4], &state[9],  &state[14]);
    }

    for (int i = 0; i < 16; i++) {
        store32_le(out + (i * 4), state[i] + init_state[i]);
    }
}

ECHO6_API void echo6_block(
    const uint8_t key[ECHO6_KEY_SIZE],
    uint64_t counter,
    const uint8_t nonce[ECHO6_NONCE_SIZE],
    uint8_t out[ECHO6_BLOCK_SIZE]
) {
    uint32_t key_words[8];
    uint32_t scratch_state[16];

    for (int i = 0; i < 8; i++) {
        key_words[i] = load32_le(key + (i * 4));
    }

    echo6_block_core(key_words, counter, load32_le(nonce), load32_le(nonce + 4), out, scratch_state);

    echo6_wipe(key_words, sizeof(key_words));
    echo6_wipe(scratch_state, sizeof(scratch_state));
}

#if defined(__AVX2__)

static inline __m256i rotl32_avx2(__m256i x, int n) {
    return _mm256_or_si256(_mm256_slli_epi32(x, n), _mm256_srli_epi32(x, 32 - n));
}

static inline __m256i rotl16_avx2(__m256i x) {
    const __m256i shuf = _mm256_setr_epi8(
        2,3,0,1, 6,7,4,5, 10,11,8,9, 14,15,12,13,
        2,3,0,1, 6,7,4,5, 10,11,8,9, 14,15,12,13
    );
    return _mm256_shuffle_epi8(x, shuf);
}

static inline __m256i rotl8_avx2(__m256i x) {
    const __m256i shuf = _mm256_setr_epi8(
        3,0,1,2, 7,4,5,6, 11,8,9,10, 15,12,13,14,
        3,0,1,2, 7,4,5,6, 11,8,9,10, 15,12,13,14
    );
    return _mm256_shuffle_epi8(x, shuf);
}

#define QR_AVX2(a, b, c, d) do { \
    a = _mm256_add_epi32(a, b); d = _mm256_xor_si256(d, a); d = rotl16_avx2(d); \
    c = _mm256_add_epi32(c, d); b = _mm256_xor_si256(b, c); b = rotl32_avx2(b, 12); \
    a = _mm256_add_epi32(a, b); d = _mm256_xor_si256(d, a); d = rotl8_avx2(d); \
    c = _mm256_add_epi32(c, d); b = _mm256_xor_si256(b, c); b = rotl32_avx2(b, 7); \
} while (0)

/* Processes 8 blocks simultaneously (512 bytes at once) */
static void echo6_xor_8blocks_avx2(
    const uint32_t key_words[8],
    uint64_t counter,
    uint32_t nonce0,
    uint32_t nonce1,
    const uint8_t *in,
    uint8_t *out
) {
    __m256i init[16];
    __m256i s[16];

    init[0]  = _mm256_set1_epi32(0x4f484345U);
    init[1]  = _mm256_set1_epi32(0x3231352dU);
    init[2]  = _mm256_set1_epi32(0x2d32562dU);
    init[3]  = _mm256_set1_epi32(0x45524f43U);

    for (int i = 0; i < 8; i++) {
        init[4 + i] = _mm256_set1_epi32((int)key_words[i]);
    }

    init[12] = _mm256_setr_epi32(
        (int)(counter + 0), (int)(counter + 1), (int)(counter + 2), (int)(counter + 3),
        (int)(counter + 4), (int)(counter + 5), (int)(counter + 6), (int)(counter + 7)
    );
    init[13] = _mm256_setr_epi32(
        (int)((counter + 0) >> 32), (int)((counter + 1) >> 32),
        (int)((counter + 2) >> 32), (int)((counter + 3) >> 32),
        (int)((counter + 4) >> 32), (int)((counter + 5) >> 32),
        (int)((counter + 6) >> 32), (int)((counter + 7) >> 32)
    );
    init[14] = _mm256_set1_epi32((int)nonce0);
    init[15] = _mm256_set1_epi32((int)nonce1);

    for (int i = 0; i < 16; i++) s[i] = init[i];

    for (int i = 0; i < (ECHO6_ROUNDS / 2); i++) {
        QR_AVX2(s[0], s[4], s[8],  s[12]);
        QR_AVX2(s[1], s[5], s[9],  s[13]);
        QR_AVX2(s[2], s[6], s[10], s[14]);
        QR_AVX2(s[3], s[7], s[11], s[15]);

        QR_AVX2(s[0], s[5], s[10], s[15]);
        QR_AVX2(s[1], s[6], s[11], s[12]);
        QR_AVX2(s[2], s[7], s[8],  s[13]);
        QR_AVX2(s[3], s[4], s[9],  s[14]);
    }

    for (int i = 0; i < 16; i++) {
        s[i] = _mm256_add_epi32(s[i], init[i]);
    }

    /* Transpose 8x8 32-bit words to write the 8 contiguous blocks */
    uint32_t ks[16][8] __attribute__((aligned(32)));
    for (int i = 0; i < 16; i++) {
        _mm256_store_si256((__m256i *)ks[i], s[i]);
    }

    uint32_t blk[16];
    for (int b = 0; b < 8; b++) {
        for (int w = 0; w < 16; w++) {
            blk[w] = ks[w][b];
        }
        const uint8_t *ks_bytes = (const uint8_t *)blk;
        __m256i v_in0 = _mm256_loadu_si256((const __m256i *)(in + b * 64));
        __m256i v_in1 = _mm256_loadu_si256((const __m256i *)(in + b * 64 + 32));
        __m256i v_ks0 = _mm256_loadu_si256((const __m256i *)(ks_bytes));
        __m256i v_ks1 = _mm256_loadu_si256((const __m256i *)(ks_bytes + 32));
        _mm256_storeu_si256((__m256i *)(out + b * 64),      _mm256_xor_si256(v_in0, v_ks0));
        _mm256_storeu_si256((__m256i *)(out + b * 64 + 32), _mm256_xor_si256(v_in1, v_ks1));
    }

    echo6_wipe(blk, sizeof(blk));
    echo6_wipe(ks, sizeof(ks));
}
#endif

ECHO6_API void echo6_xor_stream(
    const uint8_t key[ECHO6_KEY_SIZE],
    uint64_t initial_counter,
    const uint8_t nonce[ECHO6_NONCE_SIZE],
    const uint8_t *in,
    uint8_t *out,
    size_t len
) {
    if (len == 0) return;

    uint32_t key_words[8];
    uint32_t scratch_state[16];
    uint8_t keystream[ECHO6_BLOCK_SIZE];

    for (int i = 0; i < 8; i++) {
        key_words[i] = load32_le(key + (i * 4));
    }
    uint32_t nonce0 = load32_le(nonce);
    uint32_t nonce1 = load32_le(nonce + 4);

    uint64_t counter = initial_counter;
    size_t offset = 0;

#if defined(__AVX2__)
    /* Fast processing in 512-byte chunks (8 blocks of 64 bytes) */
    while (len - offset >= 512) {
        echo6_xor_8blocks_avx2(key_words, counter, nonce0, nonce1, in + offset, out + offset);
        offset += 512;
        counter += 8;
    }
#endif

    /* Process remaining blocks (< 512 bytes) */
    while (offset < len) {
        echo6_block_core(key_words, counter, nonce0, nonce1, keystream, scratch_state);
        size_t chunk = (len - offset < ECHO6_BLOCK_SIZE) ? (len - offset) : ECHO6_BLOCK_SIZE;

        for (size_t i = 0; i < chunk; i++) {
            out[offset + i] = in[offset + i] ^ keystream[i];
        }

        offset += chunk;
        counter++;
    }

    /* Single cleanup at end of stream */
    echo6_wipe(key_words, sizeof(key_words));
    echo6_wipe(scratch_state, sizeof(scratch_state));
    echo6_wipe(keystream, sizeof(keystream));
}