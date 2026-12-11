#include "echo6_aead.h"
#include <string.h>
#if defined(__x86_64__) || defined(_M_X64)
  #include <immintrin.h>
  #include <cpuid.h>
  #define ECHO6_CAN_SHANI 1
#endif

#ifdef _WIN32
  #include <windows.h>
  #include <bcrypt.h>
#else
  #include <stdio.h>
#endif

/* --- 1. Constant-Time Utility & System RNG --- */

ECHO6_API int echo6_ct_memcmp(const void *a, const void *b, size_t len) {
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (pa[i] ^ pb[i]);
    }
    return (diff == 0) ? 0 : -1;
}

static int echo6_random_bytes(uint8_t *buf, size_t len) {
#ifdef _WIN32
    if (BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return -1;
    }
    return 0;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t r = fread(buf, 1, len, f);
    fclose(f);
    return (r == len) ? 0 : -1;
#endif
}

/* --- 2. High-Speed SHA-256 Implementation (64-byte block processing) --- */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} sha256_ctx;

static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

#define ROTR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define LOAD32_BE(p) ( \
    ((uint32_t)((const uint8_t *)(p))[0] << 24) | \
    ((uint32_t)((const uint8_t *)(p))[1] << 16) | \
    ((uint32_t)((const uint8_t *)(p))[2] << 8)  | \
    ((uint32_t)((const uint8_t *)(p))[3]) )

#define SHA256_STEP(a, b, c, d, e, f, g, h, k, w) do { \
    uint32_t S1 = ROTR32(e, 6) ^ ROTR32(e, 11) ^ ROTR32(e, 25); \
    uint32_t ch = (e & f) ^ ((~e) & g); \
    uint32_t t1 = h + S1 + ch + (k) + (w); \
    uint32_t S0 = ROTR32(a, 2) ^ ROTR32(a, 13) ^ ROTR32(a, 22); \
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c); \
    uint32_t t2 = S0 + maj; \
    d += t1; \
    h = t1 + t2; \
} while (0)

static void sha256_transform_scalar(sha256_ctx *ctx, const uint8_t data[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = LOAD32_BE(data + (i * 4));
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROTR32(w[i - 15], 7) ^ ROTR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROTR32(w[i - 2], 17) ^ ROTR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];

    for (int i = 0; i < 64; i += 8) {
        SHA256_STEP(a, b, c, d, e, f, g, h, K256[i + 0], w[i + 0]);
        SHA256_STEP(h, a, b, c, d, e, f, g, K256[i + 1], w[i + 1]);
        SHA256_STEP(g, h, a, b, c, d, e, f, K256[i + 2], w[i + 2]);
        SHA256_STEP(f, g, h, a, b, c, d, e, K256[i + 3], w[i + 3]);
        SHA256_STEP(e, f, g, h, a, b, c, d, K256[i + 4], w[i + 4]);
        SHA256_STEP(d, e, f, g, h, a, b, c, K256[i + 5], w[i + 5]);
        SHA256_STEP(c, d, e, f, g, h, a, b, K256[i + 6], w[i + 6]);
        SHA256_STEP(b, c, d, e, f, g, h, a, K256[i + 7], w[i + 7]);
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

#ifdef ECHO6_CAN_SHANI
__attribute__((target("sha,sse4.1")))
static void sha256_transform_shani(uint32_t state[8], const uint8_t block[64]) {
    __m128i STATE0, STATE1, MSG, TMP;
    __m128i MSG0, MSG1, MSG2, MSG3;
    __m128i ABEF_SAVE, CDGH_SAVE;

    const __m128i MASK = _mm_set_epi64x(0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL);

    /* Explicit hardware register layout required by _mm_sha256rnds2_epu32:
     * STATE0 = [A, B, E, F] (lane3=A, lane2=B, lane1=E, lane0=F)
     * STATE1 = [C, D, G, H] (lane3=C, lane2=D, lane1=G, lane0=H) */
    STATE0 = _mm_set_epi32(state[0], state[1], state[4], state[5]);
    STATE1 = _mm_set_epi32(state[2], state[3], state[6], state[7]);

    ABEF_SAVE = STATE0;
    CDGH_SAVE = STATE1;

    /* Rounds 0..3 */
    MSG0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(block + 0)), MASK);
    MSG  = _mm_add_epi32(MSG0, _mm_set_epi32(0xE9B5DBA5, 0xB5C0FBCF, 0x71374491, 0x428A2F98));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    MSG  = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);

    /* Rounds 4..7 */
    MSG1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(block + 16)), MASK);
    MSG  = _mm_add_epi32(MSG1, _mm_set_epi32(0xAB1C5ED5, 0x923F82A4, 0x59F111F1, 0x3956C25B));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    MSG  = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG0 = _mm_sha256msg1_epu32(MSG0, MSG1);

    /* Rounds 8..11 */
    MSG2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(block + 32)), MASK);
    MSG  = _mm_add_epi32(MSG2, _mm_set_epi32(0x550C7DC3, 0x243185BE, 0x12835B01, 0xD807AA98));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    MSG  = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG1 = _mm_sha256msg1_epu32(MSG1, MSG2);

    /* Rounds 12..15 */
    MSG3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(block + 48)), MASK);
    MSG  = _mm_add_epi32(MSG3, _mm_set_epi32(0xC19BF174, 0x9BDC06A7, 0x80DEB1FE, 0x72BE5D74));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP  = _mm_alignr_epi8(MSG3, MSG2, 4);
    MSG0 = _mm_add_epi32(MSG0, TMP);
    MSG0 = _mm_sha256msg2_epu32(MSG0, MSG3);
    MSG  = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG2 = _mm_sha256msg1_epu32(MSG2, MSG3);

    /* Rounds 16..19 */
    MSG  = _mm_add_epi32(MSG0, _mm_set_epi32(0x240CA1CC, 0x0FC19DC6, 0xEFBE4786, 0xE49B69C1));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP  = _mm_alignr_epi8(MSG0, MSG3, 4);
    MSG1 = _mm_add_epi32(MSG1, TMP);
    MSG1 = _mm_sha256msg2_epu32(MSG1, MSG0);
    MSG  = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG3 = _mm_sha256msg1_epu32(MSG3, MSG0);

    /* Rounds 20..23 */
    MSG  = _mm_add_epi32(MSG1, _mm_set_epi32(0x76F988DA, 0x5CB0A9DC, 0x4A7484AA, 0x2DE92C6F));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP  = _mm_alignr_epi8(MSG1, MSG0, 4);
    MSG2 = _mm_add_epi32(MSG2, TMP);
    MSG2 = _mm_sha256msg2_epu32(MSG2, MSG1);
    MSG  = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG0 = _mm_sha256msg1_epu32(MSG0, MSG1);

    /* Rounds 24..27 */
    MSG  = _mm_add_epi32(MSG2, _mm_set_epi32(0xBF597FC7, 0xB00327C8, 0xA831C66D, 0x983E5152));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP  = _mm_alignr_epi8(MSG2, MSG1, 4);
    MSG3 = _mm_add_epi32(MSG3, TMP);
    MSG3 = _mm_sha256msg2_epu32(MSG3, MSG2);
    MSG  = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG1 = _mm_sha256msg1_epu32(MSG1, MSG2);

    /* Rounds 28..31 */
    MSG  = _mm_add_epi32(MSG3, _mm_set_epi32(0x14292967, 0x06CA6351, 0xD5A79147, 0xC6E00BF3));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP  = _mm_alignr_epi8(MSG3, MSG2, 4);
    MSG0 = _mm_add_epi32(MSG0, TMP);
    MSG0 = _mm_sha256msg2_epu32(MSG0, MSG3);
    MSG  = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG2 = _mm_sha256msg1_epu32(MSG2, MSG3);

    /* Rounds 32..35 */
    MSG  = _mm_add_epi32(MSG0, _mm_set_epi32(0x53380D13, 0x4D2C6DFC, 0x2E1B2138, 0x27B70A85));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP  = _mm_alignr_epi8(MSG0, MSG3, 4);
    MSG1 = _mm_add_epi32(MSG1, TMP);
    MSG1 = _mm_sha256msg2_epu32(MSG1, MSG0);
    MSG  = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG3 = _mm_sha256msg1_epu32(MSG3, MSG0);

    /* Rounds 36..39 */
    MSG  = _mm_add_epi32(MSG1, _mm_set_epi32(0x92722C85, 0x81C2C92E, 0x766A0ABB, 0x650A7354));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP  = _mm_alignr_epi8(MSG1, MSG0, 4);
    MSG2 = _mm_add_epi32(MSG2, TMP);
    MSG2 = _mm_sha256msg2_epu32(MSG2, MSG1);
    MSG  = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG0 = _mm_sha256msg1_epu32(MSG0, MSG1);

    /* Rounds 40..43 */
    MSG  = _mm_add_epi32(MSG2, _mm_set_epi32(0xC76C51A3, 0xC24B8B70, 0xA81A664B, 0xA2BFE8A1));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP  = _mm_alignr_epi8(MSG2, MSG1, 4);
    MSG3 = _mm_add_epi32(MSG3, TMP);
    MSG3 = _mm_sha256msg2_epu32(MSG3, MSG2);
    MSG  = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG1 = _mm_sha256msg1_epu32(MSG1, MSG2);

    /* Rounds 44..47 */
    MSG  = _mm_add_epi32(MSG3, _mm_set_epi32(0x106AA070, 0xF40E3585, 0xD6990624, 0xD192E819));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP  = _mm_alignr_epi8(MSG3, MSG2, 4);
    MSG0 = _mm_add_epi32(MSG0, TMP);
    MSG0 = _mm_sha256msg2_epu32(MSG0, MSG3);
    MSG  = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG2 = _mm_sha256msg1_epu32(MSG2, MSG3);

    /* Rounds 48..51 */
    MSG  = _mm_add_epi32(MSG0, _mm_set_epi32(0x34B0BCB5, 0x2748774C, 0x1E376C08, 0x19A4C116));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP  = _mm_alignr_epi8(MSG0, MSG3, 4);
    MSG1 = _mm_add_epi32(MSG1, TMP);
    MSG1 = _mm_sha256msg2_epu32(MSG1, MSG0);
    MSG  = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG3 = _mm_sha256msg1_epu32(MSG3, MSG0);

    /* Rounds 52..55 */
    MSG  = _mm_add_epi32(MSG1, _mm_set_epi32(0x682E6FF3, 0x5B9CCA4F, 0x4ED8AA4A, 0x391C0CB3));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP  = _mm_alignr_epi8(MSG1, MSG0, 4);
    MSG2 = _mm_add_epi32(MSG2, TMP);
    MSG2 = _mm_sha256msg2_epu32(MSG2, MSG1);
    MSG  = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG0 = _mm_sha256msg1_epu32(MSG0, MSG1);

    /* Rounds 56..59 */
    MSG  = _mm_add_epi32(MSG2, _mm_set_epi32(0x8CC70208, 0x84C87814, 0x78A5636F, 0x748F82EE));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP  = _mm_alignr_epi8(MSG2, MSG1, 4);
    MSG3 = _mm_add_epi32(MSG3, TMP);
    MSG3 = _mm_sha256msg2_epu32(MSG3, MSG2);
    MSG  = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG1 = _mm_sha256msg1_epu32(MSG1, MSG2);

    /* Rounds 60..63 */
    MSG  = _mm_add_epi32(MSG3, _mm_set_epi32(0xC67178F2, 0xBEF9A3F7, 0xA4506CEB, 0x90BEFFFA));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    MSG  = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);

    /* Feed-forward addition and explicit lane store */
    STATE0 = _mm_add_epi32(STATE0, ABEF_SAVE);
    STATE1 = _mm_add_epi32(STATE1, CDGH_SAVE);

    uint32_t abef[4], cdgh[4];
    _mm_storeu_si128((__m128i *)abef, STATE0);
    _mm_storeu_si128((__m128i *)cdgh, STATE1);

    state[0] = abef[3]; /* A */
    state[1] = abef[2]; /* B */
    state[2] = cdgh[3]; /* C */
    state[3] = cdgh[2]; /* D */
    state[4] = abef[1]; /* E */
    state[5] = abef[0]; /* F */
    state[6] = cdgh[1]; /* G */
    state[7] = cdgh[0]; /* H */
}
#endif

/* Runtime dispatcher: queries hardware CPUID (EAX=7, ECX=0, EBX bit 29) for SHA-NI (thread-safe) */
static void sha256_transform(sha256_ctx *ctx, const uint8_t block[64]) {
#ifdef ECHO6_CAN_SHANI
    static int has_shani = -1;
    int cached = __atomic_load_n(&has_shani, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cached < 0, 0)) {
        unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
            cached = ((ebx >> 29) & 1) ? 1 : 0;
        } else {
            cached = 0;
        }
        __atomic_store_n(&has_shani, cached, __ATOMIC_RELEASE);
    }
    if (cached) {
        sha256_transform_shani(ctx->state, block);
        return;
    }
#endif
    sha256_transform_scalar(ctx, block);
}

static void sha256_init(sha256_ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
}

static void sha256_update(sha256_ctx *ctx, const uint8_t *data, size_t len) {
    if (len == 0) return;

    size_t offset = 0;

    /* 1. Fill the partial buffer if it exists */
    if (ctx->datalen > 0) {
        size_t space = 64 - ctx->datalen;
        if (len < space) {
            memcpy(ctx->data + ctx->datalen, data, len);
            ctx->datalen += len;
            return;
        }
        memcpy(ctx->data + ctx->datalen, data, space);
        sha256_transform(ctx, ctx->data);
        ctx->bitlen += 512;
        ctx->datalen = 0;
        offset += space;
    }

    /* 2. Process all full 64-byte blocks directly without copying */
    while (len - offset >= 64) {
        sha256_transform(ctx, data + offset);
        ctx->bitlen += 512;
        offset += 64;
    }

    /* 3. Keep the remainder (< 64 bytes) */
    size_t rem = len - offset;
    if (rem > 0) {
        memcpy(ctx->data, data + offset, rem);
        ctx->datalen = rem;
    }
}

static void sha256_final(sha256_ctx *ctx, uint8_t hash[32]) {
    size_t i = ctx->datalen;

    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        if (i < 56) memset(ctx->data + i, 0x00, 56 - i);
    } else {
        ctx->data[i++] = 0x80;
        if (i < 64) memset(ctx->data + i, 0x00, 64 - i);
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }

    ctx->bitlen += ctx->datalen * 8;
    for (int j = 0; j < 8; j++) {
        ctx->data[63 - j] = (uint8_t)(ctx->bitlen >> (j * 8));
    }
    sha256_transform(ctx, ctx->data);

    for (int k = 0; k < 8; ++k) {
        hash[k * 4 + 0] = (uint8_t)((ctx->state[k] >> 24) & 0xFF);
        hash[k * 4 + 1] = (uint8_t)((ctx->state[k] >> 16) & 0xFF);
        hash[k * 4 + 2] = (uint8_t)((ctx->state[k] >> 8)  & 0xFF);
        hash[k * 4 + 3] = (uint8_t)((ctx->state[k])       & 0xFF);
    }
}

ECHO6_API void echo6_sha256(const uint8_t *data, size_t len, uint8_t digest[32]) {
    sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, digest);
    echo6_wipe(&ctx, sizeof(ctx));
}

ECHO6_API void echo6_hmac_sha256(
    const uint8_t *key, size_t key_len,
    const uint8_t *data, size_t data_len,
    uint8_t mac[32]
) {
    uint8_t k_ipad[64], k_opad[64], tk[32];
    if (key_len > 64) {
        echo6_sha256(key, key_len, tk);
        key = tk;
        key_len = 32;
    }

    memset(k_ipad, 0x36, 64);
    memset(k_opad, 0x5c, 64);
    for (size_t i = 0; i < key_len; i++) {
        k_ipad[i] ^= key[i];
        k_opad[i] ^= key[i];
    }

    sha256_ctx ctx;
    uint8_t inner_hash[32];

    sha256_init(&ctx);
    sha256_update(&ctx, k_ipad, 64);
    sha256_update(&ctx, data, data_len);
    sha256_final(&ctx, inner_hash);

    sha256_init(&ctx);
    sha256_update(&ctx, k_opad, 64);
    sha256_update(&ctx, inner_hash, 32);
    sha256_final(&ctx, mac);

    echo6_wipe(k_ipad, sizeof(k_ipad));
    echo6_wipe(k_opad, sizeof(k_opad));
    echo6_wipe(tk, sizeof(tk));
    echo6_wipe(inner_hash, sizeof(inner_hash));
    echo6_wipe(&ctx, sizeof(ctx));
}

/* --- 3. PBKDF2-HMAC-SHA256 with precomputed ipad/opad states --- */

ECHO6_API void echo6_pbkdf2_sha256(
    const uint8_t *password, size_t pass_len,
    const uint8_t *salt, size_t salt_len,
    uint32_t iterations,
    uint8_t *out_key, size_t out_len
) {
    uint8_t k_ipad[64], k_opad[64], tk[32];
    const uint8_t *k_ptr = password;
    size_t k_len = pass_len;

    if (k_len > 64) {
        echo6_sha256(password, pass_len, tk);
        k_ptr = tk;
        k_len = 32;
    }

    memset(k_ipad, 0x36, 64);
    memset(k_opad, 0x5c, 64);
    for (size_t i = 0; i < k_len; i++) {
        k_ipad[i] ^= k_ptr[i];
        k_opad[i] ^= k_ptr[i];
    }

    /* Precompute HMAC contexts to avoid 400,000 redundant transformations */
    sha256_ctx base_ipad, base_opad, ctx;
    sha256_init(&base_ipad);
    sha256_update(&base_ipad, k_ipad, 64);

    sha256_init(&base_opad);
    sha256_update(&base_opad, k_opad, 64);

    uint32_t block_num = 1;
    size_t offset = 0;
    uint8_t u[32], t[32], be_block[4];

    while (offset < out_len) {
        be_block[0] = (uint8_t)((block_num >> 24) & 0xFF);
        be_block[1] = (uint8_t)((block_num >> 16) & 0xFF);
        be_block[2] = (uint8_t)((block_num >> 8)  & 0xFF);
        be_block[3] = (uint8_t)(block_num & 0xFF);

        ctx = base_ipad;
        sha256_update(&ctx, salt, salt_len);
        sha256_update(&ctx, be_block, 4);
        sha256_final(&ctx, u);

        ctx = base_opad;
        sha256_update(&ctx, u, 32);
        sha256_final(&ctx, u);

        memcpy(t, u, 32);

        for (uint32_t it = 1; it < iterations; it++) {
            ctx = base_ipad;
            sha256_update(&ctx, u, 32);
            sha256_final(&ctx, u);

            ctx = base_opad;
            sha256_update(&ctx, u, 32);
            sha256_final(&ctx, u);

            for (int b = 0; b < 32; b++) t[b] ^= u[b];
        }

        size_t chunk = (out_len - offset < 32) ? (out_len - offset) : 32;
        memcpy(out_key + offset, t, chunk);

        offset += chunk;
        block_num++;
    }

    echo6_wipe(k_ipad, sizeof(k_ipad));
    echo6_wipe(k_opad, sizeof(k_opad));
    echo6_wipe(tk, sizeof(tk));
    echo6_wipe(&base_ipad, sizeof(base_ipad));
    echo6_wipe(&base_opad, sizeof(base_opad));
    echo6_wipe(&ctx, sizeof(ctx));
    echo6_wipe(u, sizeof(u));
    echo6_wipe(t, sizeof(t));
}

/* --- 4. Complete Encrypt-then-MAC AEAD --- */

ECHO6_API int echo6_encrypt_password(
    const char *password,
    uint32_t iterations,
    const uint8_t *in, size_t in_len,
    uint8_t *out, size_t *out_len
) {
    if (!password || !out || !out_len || (!in && in_len > 0)) {
        return ECHO6_ERR_INVALID_ARG;
    }

    size_t pass_len = strlen(password);
    if (pass_len < ECHO6_MIN_PASS_LEN) {
        return ECHO6_ERR_WEAK_PASS;
    }

    if (iterations == 0) {
        iterations = ECHO6_DEFAULT_ITERS;
    }

    if (iterations < ECHO6_MIN_ITERS || iterations > ECHO6_MAX_ITERS) {
        return ECHO6_ERR_INVALID_ARG;
    }

    uint8_t salt[ECHO6_SALT_SIZE];
    uint8_t nonce[ECHO6_NONCE_SIZE];

    if (echo6_random_bytes(salt, sizeof(salt)) != 0 ||
        echo6_random_bytes(nonce, sizeof(nonce)) != 0) {
        return ECHO6_ERR_RNG_FAILED;
    }

    uint8_t master_key[64];
    echo6_pbkdf2_sha256((const uint8_t *)password, pass_len, salt, sizeof(salt), iterations, master_key, sizeof(master_key));

    const uint8_t *enc_key = master_key;
    const uint8_t *mac_key = master_key + 32;

    memcpy(out, "ECHO6\x01", 6);
    out[6] = (uint8_t)(iterations & 0xFF);
    out[7] = (uint8_t)((iterations >> 8) & 0xFF);
    out[8] = (uint8_t)((iterations >> 16) & 0xFF);
    out[9] = (uint8_t)((iterations >> 24) & 0xFF);
    memcpy(out + 10, salt, ECHO6_SALT_SIZE);
    memcpy(out + 26, nonce, ECHO6_NONCE_SIZE);

    if (in_len > 0) {
        echo6_xor_stream(enc_key, 1, nonce, in, out + ECHO6_HEADER_SIZE, in_len);
    }

    size_t auth_data_len = ECHO6_HEADER_SIZE + in_len;
    echo6_hmac_sha256(mac_key, 32, out, auth_data_len, out + auth_data_len);

    *out_len = auth_data_len + ECHO6_TAG_SIZE;

    echo6_wipe(master_key, sizeof(master_key));
    echo6_wipe(salt, sizeof(salt));
    echo6_wipe(nonce, sizeof(nonce));

    return ECHO6_OK;
}

ECHO6_API int echo6_decrypt_password(
    const char *password,
    const uint8_t *in, size_t in_len,
    uint8_t *out, size_t *out_len
) {
    if (!password || !in || !out || !out_len) {
        return ECHO6_ERR_INVALID_ARG;
    }

    size_t pass_len = strlen(password);
    if (pass_len < ECHO6_MIN_PASS_LEN) {
        return ECHO6_ERR_WEAK_PASS;
    }

    if (in_len < ECHO6_OVERHEAD) {
        return ECHO6_ERR_BAD_FORMAT;
    }

    if (memcmp(in, "ECHO6\x01", 6) != 0) {
        return ECHO6_ERR_BAD_FORMAT;
    }

    uint32_t iterations = ((uint32_t)in[6]) |
                          ((uint32_t)in[7] << 8) |
                          ((uint32_t)in[8] << 16) |
                          ((uint32_t)in[9] << 24);

    if (iterations < ECHO6_MIN_ITERS || iterations > ECHO6_MAX_ITERS) {
        return ECHO6_ERR_BAD_FORMAT;
    }

    const uint8_t *salt = in + 10;
    const uint8_t *nonce = in + 26;
    size_t ciphertext_len = in_len - ECHO6_OVERHEAD;
    const uint8_t *ciphertext = in + ECHO6_HEADER_SIZE;
    const uint8_t *received_tag = in + ECHO6_HEADER_SIZE + ciphertext_len;

    uint8_t master_key[64];
    echo6_pbkdf2_sha256((const uint8_t *)password, pass_len, salt, ECHO6_SALT_SIZE, iterations, master_key, sizeof(master_key));

    const uint8_t *enc_key = master_key;
    const uint8_t *mac_key = master_key + 32;

    uint8_t expected_tag[ECHO6_TAG_SIZE];
    echo6_hmac_sha256(mac_key, 32, in, ECHO6_HEADER_SIZE + ciphertext_len, expected_tag);

    if (ciphertext_len > 0) {
        echo6_xor_stream(enc_key, 1, nonce, ciphertext, out, ciphertext_len);
    }

    int auth_status = echo6_ct_memcmp(received_tag, expected_tag, ECHO6_TAG_SIZE);

    echo6_wipe(master_key, sizeof(master_key));
    echo6_wipe(expected_tag, sizeof(expected_tag));

    if (auth_status != 0) {
        if (ciphertext_len > 0) {
            echo6_wipe(out, ciphertext_len);
        }
        *out_len = 0;
        return ECHO6_ERR_AUTH_FAILED;
    }

    *out_len = ciphertext_len;
    return ECHO6_OK;
}

/* --- 5. High-Frequency API via Pre-Derived Master Key (Without PBKDF2) --- */

ECHO6_API int echo6_derive_key(
    const char *password,
    const uint8_t *salt,
    uint32_t iterations,
    uint8_t out_salt[ECHO6_SALT_SIZE],
    uint8_t out_master_key[ECHO6_MASTER_KEY_SIZE]
) {
    if (!password || !out_master_key) {
        return ECHO6_ERR_INVALID_ARG;
    }

    size_t pass_len = strlen(password);
    if (pass_len < ECHO6_MIN_PASS_LEN) {
        return ECHO6_ERR_WEAK_PASS;
    }

    if (iterations == 0) {
        iterations = ECHO6_DEFAULT_ITERS;
    }

    if (iterations < ECHO6_MIN_ITERS || iterations > ECHO6_MAX_ITERS) {
        return ECHO6_ERR_INVALID_ARG;
    }

    uint8_t local_salt[ECHO6_SALT_SIZE];
    if (salt != NULL) {
        memcpy(local_salt, salt, ECHO6_SALT_SIZE);
    } else {
        if (echo6_random_bytes(local_salt, ECHO6_SALT_SIZE) != 0) {
            return ECHO6_ERR_RNG_FAILED;
        }
    }

    if (out_salt != NULL) {
        memcpy(out_salt, local_salt, ECHO6_SALT_SIZE);
    }

    echo6_pbkdf2_sha256(
        (const uint8_t *)password, pass_len,
        local_salt, ECHO6_SALT_SIZE,
        iterations,
        out_master_key, ECHO6_MASTER_KEY_SIZE
    );

    echo6_wipe(local_salt, sizeof(local_salt));
    return ECHO6_OK;
}

ECHO6_API int echo6_encrypt_key(
    const uint8_t master_key[ECHO6_MASTER_KEY_SIZE],
    const uint8_t *in, size_t in_len,
    uint8_t *out, size_t *out_len
) {
    if (!master_key || !out || !out_len || (!in && in_len > 0)) {
        return ECHO6_ERR_INVALID_ARG;
    }

    uint8_t nonce[ECHO6_NONCE_SIZE];
    if (echo6_random_bytes(nonce, sizeof(nonce)) != 0) {
        return ECHO6_ERR_RNG_FAILED;
    }

    const uint8_t *enc_key = master_key;
    const uint8_t *mac_key = master_key + 32;

    /* Compact header (14 bytes): "ECHO6K\x01" + Nonce (8 bytes) */
    memcpy(out, "ECHO6K\x01", 6);
    memcpy(out + 6, nonce, ECHO6_NONCE_SIZE);

    if (in_len > 0) {
        echo6_xor_stream(enc_key, 1, nonce, in, out + ECHO6_KEY_HEADER_SIZE, in_len);
    }

    size_t auth_len = ECHO6_KEY_HEADER_SIZE + in_len;
    echo6_hmac_sha256(mac_key, 32, out, auth_len, out + auth_len);

    *out_len = auth_len + ECHO6_TAG_SIZE;
    echo6_wipe(nonce, sizeof(nonce));
    return ECHO6_OK;
}

ECHO6_API int echo6_decrypt_key(
    const uint8_t master_key[ECHO6_MASTER_KEY_SIZE],
    const uint8_t *in, size_t in_len,
    uint8_t *out, size_t *out_len
) {
    if (!master_key || !in || !out || !out_len) {
        return ECHO6_ERR_INVALID_ARG;
    }

    if (in_len < ECHO6_KEY_OVERHEAD) {
        return ECHO6_ERR_BAD_FORMAT;
    }

    if (memcmp(in, "ECHO6K\x01", 6) != 0) {
        return ECHO6_ERR_BAD_FORMAT;
    }

    const uint8_t *nonce = in + 6;
    size_t ciphertext_len = in_len - ECHO6_KEY_OVERHEAD;
    const uint8_t *ciphertext = in + ECHO6_KEY_HEADER_SIZE;
    const uint8_t *received_tag = in + ECHO6_KEY_HEADER_SIZE + ciphertext_len;

    const uint8_t *enc_key = master_key;
    const uint8_t *mac_key = master_key + 32;

    uint8_t expected_tag[ECHO6_TAG_SIZE];
    echo6_hmac_sha256(mac_key, 32, in, ECHO6_KEY_HEADER_SIZE + ciphertext_len, expected_tag);

    if (ciphertext_len > 0) {
        echo6_xor_stream(enc_key, 1, nonce, ciphertext, out, ciphertext_len);
    }

    int auth_status = echo6_ct_memcmp(received_tag, expected_tag, ECHO6_TAG_SIZE);
    echo6_wipe(expected_tag, sizeof(expected_tag));

    if (auth_status != 0) {
        if (ciphertext_len > 0) {
            echo6_wipe(out, ciphertext_len);
        }
        *out_len = 0;
        return ECHO6_ERR_AUTH_FAILED;
    }

    *out_len = ciphertext_len;
    return ECHO6_OK;
}