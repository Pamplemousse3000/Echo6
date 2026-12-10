#include "echo6.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

#ifdef _WIN32
  #include <windows.h>
  static double get_time_sec(void) {
      LARGE_INTEGER freq, counter;
      QueryPerformanceFrequency(&freq);
      QueryPerformanceCounter(&counter);
      return (double)counter.QuadPart / (double)freq.QuadPart;
  }
#else
  #define _POSIX_C_SOURCE 199309L
  #include <time.h>
  static double get_time_sec(void) {
      struct timespec ts;
      clock_gettime(CLOCK_MONOTONIC, &ts);
      return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
  }
#endif

int main(void) {
    const size_t BUF_SIZE = 100 * 1024 * 1024; /* 100 MB */
    const int ITERATIONS = 10;                  /* Total = 1 GB */

    uint8_t *buffer = (uint8_t *)malloc(BUF_SIZE);
    if (!buffer) {
        fprintf(stderr, "Memory allocation error.\n");
        return 1;
    }

    /* Initial buffer fill */
    for (size_t i = 0; i < BUF_SIZE; i += 4096) {
        buffer[i] = (uint8_t)(i & 0xFF);
    }

    uint8_t key[ECHO6_KEY_SIZE] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
        0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38
    };
    uint8_t nonce[ECHO6_NONCE_SIZE] = {0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44};

    printf("=== ECHO 6 Native Engine Benchmark (512 bits / 20 rounds) ===\n");
    printf("Warming up CPU (100 MB)...\n");

    /* Warmup pass */
    echo6_xor_stream(key, 0, nonce, buffer, buffer, BUF_SIZE);

    printf("Measuring over 1 GB (10 x 100 MB)...\n\n");

    double start = get_time_sec();
    for (int i = 0; i < ITERATIONS; i++) {
        echo6_xor_stream(key, (uint64_t)i * (BUF_SIZE / ECHO6_BLOCK_SIZE), nonce, buffer, buffer, BUF_SIZE);
    }
    double end = get_time_sec();

    double elapsed = end - start;
    double total_mb = (double)(BUF_SIZE * (size_t)ITERATIONS) / (1024.0 * 1024.0);
    double total_gb = total_mb / 1024.0;
    double mb_per_sec = total_mb / elapsed;
    double gb_per_sec = total_gb / elapsed;
    double ns_per_byte = (elapsed * 1e9) / (double)(BUF_SIZE * (size_t)ITERATIONS);

    /* Anti-optimization usage of the result */
    printf("Sample byte    : 0x%02x\n", buffer[0]);
    printf("Total time     : %.4f seconds\n", elapsed);
    printf("Raw throughput : %.2f MB/s (%.2f GB/s)\n", mb_per_sec, gb_per_sec);
    printf("Latency        : %.2f ns / byte\n", ns_per_byte);

    echo6_wipe(key, sizeof(key));
    free(buffer);
    return 0;
}