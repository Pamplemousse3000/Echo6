#include "echo6.h"
#include <stdio.h>
#include <string.h>

static void to_hex(const uint8_t *buf, size_t len, char *out_str) {
    for (size_t i = 0; i < len; i++) {
        sprintf(out_str + (i * 2), "%02x", buf[i]);
    }
    out_str[len * 2] = '\0';
}

static int verify_kat(const char *label, const uint8_t out[ECHO6_BLOCK_SIZE], const char *expected) {
    char hex_out[ECHO6_BLOCK_SIZE * 2 + 1];
    to_hex(out, ECHO6_BLOCK_SIZE, hex_out);

    int ok = (strcmp(hex_out, expected) == 0);
    printf("%s : %s\n", label, ok ? "[OK]" : "[ERROR]");
    if (!ok) {
        printf("  Obtenu  : %s\n", hex_out);
        printf("  Attendu : %s\n", expected);
    }
    return ok;
}

int main(void) {
    uint8_t out[ECHO6_BLOCK_SIZE];
    int all_passed = 1;

    /* KAT 1: Zero key, counter = 0, zero nonce */
    uint8_t key1[32] = {0};
    uint8_t nonce1[8] = {0};
    const char *expected1 = "1ad68f269db195d89dc09326ad59923d75ea068360533889fbf6126456409568530d1b18161bd14c6396a96400e99bc79d3f4e955f74b2c17d64eb16576212d7";

    echo6_block(key1, 0, nonce1, out);
    all_passed &= verify_kat("KAT 1", out, expected1);

    /* KAT 2: Zero key, counter = 1, zero nonce */
    const char *expected2 = "b334dc0291ec929eb3de79c0cb5538344cd86068cc38232edac577a31be60548c608c3461056f9f944062ae85f16fcd8af4f35eef2809add30649359ced48b75";

    echo6_block(key1, 1, nonce1, out);
    all_passed &= verify_kat("KAT 2", out, expected2);

    /* KAT 3: Key 1..8 (32-bit LE words), counter = 1, nonce 0x0102030405060708 */
    uint8_t key3[32] = {
        1,0,0,0, 2,0,0,0, 3,0,0,0, 4,0,0,0,
        5,0,0,0, 6,0,0,0, 7,0,0,0, 8,0,0,0
    };
    uint8_t nonce3[8] = {0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01};
    const char *expected3 = "1f0830430d73fa8948383247d61fcf59ecdba4eff1ff49c69736d6cf48053dc66f52db1b17130c4f7d0a0a2e45a7590a00ae389e2c9e73d59f8e1e71e21303ee";

    echo6_block(key3, 1, nonce3, out);
    all_passed &= verify_kat("KAT 3", out, expected3);

    return all_passed ? 0 : 1;
}