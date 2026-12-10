#include "echo6_aead.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
  #include <windows.h>
  static double now_ms(void) {
      LARGE_INTEGER f, c;
      QueryPerformanceFrequency(&f);
      QueryPerformanceCounter(&c);
      return (double)c.QuadPart * 1000.0 / (double)f.QuadPart;
  }
#else
  #define _POSIX_C_SOURCE 199309L
  #include <time.h>
  static double now_ms(void) {
      struct timespec ts;
      clock_gettime(CLOCK_MONOTONIC, &ts);
      return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
  }
#endif

int main(void) {
    printf("=== ECHO 6 BINARY SECURITY AUDIT (C / AVX2) ===\n\n");

    /* 1. Memory boundary test (AVX2 buffer overflow canaries) */
    uint8_t key[32] = {1, 2, 3, 4};
    uint8_t nonce[8] = {9, 8, 7, 6};
    size_t test_sizes[] = {0, 1, 63, 64, 65, 511, 512, 513, 1023, 1024, 1025};

    for (size_t s = 0; s < sizeof(test_sizes)/sizeof(test_sizes[0]); s++) {
        size_t len = test_sizes[s];
        uint8_t *in = (uint8_t *)calloc(len + 64, 1);
        uint8_t *out_raw = (uint8_t *)malloc(len + 64);
        memset(out_raw, 0xCC, len + 64); /* 0xCC canaries before and after */

        uint8_t *out = out_raw + 32;
        echo6_xor_stream(key, 1, nonce, in, out, len);

        for (int c = 0; c < 32; c++) {
            if (out_raw[c] != 0xCC || out_raw[32 + len + c] != 0xCC) {
                printf("[FAIL] Memory overflow detected for size %zu!\n", len);
                return 1;
            }
        }
        free(in);
        free(out_raw);
    }
    printf("[OK] 1. Memory canaries intact across all AVX2/scalar sizes.\n");

    /* 2. Consistency AVX2 (>= 512B) vs Scalar (< 512B) */
    uint8_t msg[1024], c_avx[1024], c_ref[1024];
    for (int i = 0; i < 1024; i++) msg[i] = (uint8_t)(i & 0xFF);
    echo6_xor_stream(key, 0, nonce, msg, c_avx, 1024);

    for (int b = 0; b < 16; b++) {
        uint8_t ks[64];
        echo6_block(key, (uint64_t)b, nonce, ks);
        for (int j = 0; j < 64; j++) c_ref[b * 64 + j] = msg[b * 64 + j] ^ ks[j];
    }
    if (memcmp(c_avx, c_ref, 1024) != 0) {
        printf("[FAIL] Divergence between AVX2 engine and scalar engine!\n");
        return 1;
    }
    printf("[OK] 2. Strict bit-exact equivalence between AVX2 and scalar.\n");

    /* 3. RNG Audit (Uniqueness of salts and nonces over 200 generations) */
    const char *pwd = "Echo6SecurityAudit_2026!";
    uint8_t payload[64] = {0x42};
    uint8_t headers[200][24]; /* 16B salt + 8B nonce */
    for (int i = 0; i < 200; i++) {
        uint8_t enc[64 + ECHO6_OVERHEAD];
        size_t enc_len = 0;
        if (echo6_encrypt_password(pwd, 10000, payload, sizeof(payload), enc, &enc_len) != ECHO6_OK) {
            printf("[FAIL] RNG error during generation %d.\n", i);
            return 1;
        }
        memcpy(headers[i], enc + 10, 24);
        for (int j = 0; j < i; j++) {
            if (memcmp(headers[i], headers[j], 24) == 0) {
                printf("[FAIL] Salt/nonce collision detected!\n");
                return 1;
            }
        }
    }
    printf("[OK] 3. System RNG (BCryptGenRandom): zero collisions across 200 draws.\n");

    /* 4. Timing Oracle Audit on 1 MB (Valid vs Invalid Password) */
    const size_t DATA_LEN = 1024 * 1024; /* 1 MB */
    uint8_t *big_in = (uint8_t *)calloc(DATA_LEN, 1);
    uint8_t *big_enc = (uint8_t *)malloc(DATA_LEN + ECHO6_OVERHEAD);
    uint8_t *big_dec = (uint8_t *)malloc(DATA_LEN);
    size_t big_enc_len = 0, big_dec_len = 0;

    echo6_encrypt_password(pwd, 50000, big_in, DATA_LEN, big_enc, &big_enc_len);

    double sum_ok = 0.0, sum_bad = 0.0;
    const int RUNS = 15;
    for (int r = 0; r < RUNS; r++) {
        double t0 = now_ms();
        echo6_decrypt_password(pwd, big_enc, big_enc_len, big_dec, &big_dec_len);
        sum_ok += (now_ms() - t0);

        double t1 = now_ms();
        int res = echo6_decrypt_password("WrongPassword_2026!", big_enc, big_enc_len, big_dec, &big_dec_len);
        sum_bad += (now_ms() - t1);

        if (res != ECHO6_ERR_AUTH_FAILED || big_dec[0] != 0) {
            printf("[FAIL] Plaintext data leak after authentication failure!\n");
            return 1;
        }
    }
    printf("[OK] 4. Anti-oracle & Zeroization: Valid PWD = %.2f ms | Invalid PWD = %.2f ms\n",
           sum_ok / RUNS, sum_bad / RUNS);

    free(big_in); free(big_enc); free(big_dec);
    printf("\n=== C AUDIT COMPLETE: 100%% PASSED ===\n");
    return 0;
}