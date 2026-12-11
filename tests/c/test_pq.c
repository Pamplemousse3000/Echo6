#define _POSIX_C_SOURCE 199309L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "echo6.h"
#include "echo6_aead.h"
#include "echo6_pq.h"

#ifdef _WIN32
  #include <windows.h>
  static double now_ms(void) {
      LARGE_INTEGER freq, counter;
      QueryPerformanceFrequency(&freq);
      QueryPerformanceCounter(&counter);
      return (double)counter.QuadPart * 1000.0 / (double)freq.QuadPart;
  }
#else
  static double now_ms(void) {
      struct timespec ts;
      clock_gettime(CLOCK_MONOTONIC, &ts);
      return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
  }
#endif

int main(void) {
    printf("=== ECHO 6 POST-QUANTUM LWE KEM NATIVE C TEST ===\n\n");

    int ret = 1;
    uint8_t *alice_pk = (uint8_t *)malloc(ECHO6_PQ_PK_BYTES);
    uint8_t *alice_sk = (uint8_t *)malloc(ECHO6_PQ_SK_BYTES);
    uint8_t *capsule  = (uint8_t *)malloc(ECHO6_PQ_CT_BYTES);
    uint8_t bob_key[ECHO6_MASTER_KEY_SIZE];
    uint8_t alice_key[ECHO6_MASTER_KEY_SIZE];
    uint8_t fake_key[ECHO6_MASTER_KEY_SIZE];

    if (!alice_pk || !alice_sk || !capsule) {
        printf("[FAIL] Memory allocation error.\n");
        goto cleanup;
    }

    /* 1. Keypair Generation */
    double t0 = now_ms();
    if (echo6_pq_keypair(alice_pk, alice_sk) != ECHO6_OK) {
        printf("[FAIL] Keypair generation failed.\n");
        goto cleanup;
    }
    double t1 = now_ms();
    printf("[OK] 1. Alice Keypair generated in %.2f ms (PK: %d B, SK: %d B)\n",
           t1 - t0, ECHO6_PQ_PK_BYTES, ECHO6_PQ_SK_BYTES);

    /* 2. Encapsulation (Bob -> Alice) */
    double t2 = now_ms();
    if (echo6_pq_encaps(alice_pk, capsule, bob_key) != ECHO6_OK) {
        printf("[FAIL] Encapsulation failed.\n");
        goto cleanup;
    }
    double t3 = now_ms();
    printf("[OK] 2. Bob Encapsulation completed in %.2f ms (Capsule: %d B)\n",
           t3 - t2, ECHO6_PQ_CT_BYTES);

    /* 3. Decapsulation (Alice) */
    double t4 = now_ms();
    if (echo6_pq_decaps(alice_sk, capsule, alice_key) != ECHO6_OK) {
        printf("[FAIL] Decapsulation failed.\n");
        goto cleanup;
    }
    double t5 = now_ms();

    if (memcmp(alice_key, bob_key, ECHO6_MASTER_KEY_SIZE) != 0) {
        printf("[FAIL] Shared 512-bit master keys do not match!\n");
        goto cleanup;
    }
    printf("[OK] 3. Alice Decapsulation completed in %.2f ms - Shared 512-bit key matches!\n",
           t5 - t4);

    /* 4. End-to-End Authenticated Encryption with Shared PQ Key */
    const uint8_t msg[] = "Native C Post-Quantum Authenticated Tunnel Verified!";
    uint8_t ct_msg[sizeof(msg) + ECHO6_KEY_OVERHEAD];
    uint8_t pt_msg[sizeof(msg)];
    size_t ct_len = 0, pt_len = 0;

    if (echo6_encrypt_key(bob_key, msg, sizeof(msg), ct_msg, &ct_len) != ECHO6_OK ||
        echo6_decrypt_key(alice_key, ct_msg, ct_len, pt_msg, &pt_len) != ECHO6_OK ||
        pt_len != sizeof(msg) || memcmp(msg, pt_msg, sizeof(msg)) != 0) {
        printf("[FAIL] AEAD communication with shared PQ key failed!\n");
        goto cleanup;
    }
    printf("[OK] 4. End-to-end AEAD encryption/decryption verified in pure C.\n");

    /* 5. CCA2 Implicit Rejection Test (Tampered Capsule) */
    capsule[42] ^= 0x01; /* Flip 1 bit */
    if (echo6_pq_decaps(alice_sk, capsule, fake_key) != ECHO6_OK) {
        printf("[FAIL] Decaps returned an error code instead of implicit rejection.\n");
        goto cleanup;
    }
    if (memcmp(fake_key, bob_key, ECHO6_MASTER_KEY_SIZE) == 0) {
        printf("[FAIL] CCA2 implicit rejection failed: identical key derived!\n");
        goto cleanup;
    }
    if (echo6_decrypt_key(fake_key, ct_msg, ct_len, pt_msg, &pt_len) != ECHO6_ERR_AUTH_FAILED) {
        printf("[FAIL] Tampered capsule allowed AEAD decryption!\n");
        goto cleanup;
    }
    printf("[OK] 5. CCA2 implicit rejection verified (1-bit capsule tamper blocked).\n");

    printf("\n=== NATIVE C PQ TEST SUITE: 100%% PASSED ===\n");
    ret = 0;

cleanup:
    if (alice_sk) echo6_wipe(alice_sk, ECHO6_PQ_SK_BYTES);
    echo6_wipe(bob_key, sizeof(bob_key));
    echo6_wipe(alice_key, sizeof(alice_key));
    echo6_wipe(fake_key, sizeof(fake_key));
    free(alice_pk);
    free(alice_sk);
    free(capsule);
    return ret;
}