#include "echo6_file.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>

#ifdef _WIN32
  #include <windows.h>
  #include <bcrypt.h>
#else
  #include <sys/stat.h>
  #include <unistd.h>
#endif

/* Detects if two paths point to the exact same physical file (handles relative paths & symlinks) */
static int is_same_physical_file(const char *path1, const char *path2) {
#ifdef _WIN32
    HANDLE h1 = CreateFileA(path1, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h1 == INVALID_HANDLE_VALUE) return 0;

    HANDLE h2 = CreateFileA(path2, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h2 == INVALID_HANDLE_VALUE) {
        CloseHandle(h1);
        return 0;
    }

    BY_HANDLE_FILE_INFORMATION info1, info2;
    int same = 0;
    if (GetFileInformationByHandle(h1, &info1) && GetFileInformationByHandle(h2, &info2)) {
        if (info1.dwVolumeSerialNumber == info2.dwVolumeSerialNumber &&
            info1.nFileIndexHigh == info2.nFileIndexHigh &&
            info1.nFileIndexLow == info2.nFileIndexLow) {
            same = 1;
        }
    }
    CloseHandle(h1);
    CloseHandle(h2);
    return same;
#else
    struct stat s1, s2;
    if (stat(path1, &s1) != 0 || stat(path2, &s2) != 0) return 0;
    return (s1.st_dev == s2.st_dev && s1.st_ino == s2.st_ino);
#endif
}

/* Checks if a destination path already exists to prevent silent third-party overwrites */
static int destination_exists(const char *path) {
    FILE *f = fopen(path, "rb");
    if (f) {
        fclose(f);
        return 1;
    }
    return 0;
}

/* Opens a temporary file exclusively with restrictive owner-only permissions (0600 on POSIX) */
static FILE *open_exclusive_temp(const char *temp_path) {
#ifdef _WIN32
    return fopen(temp_path, "wbx");
#else
    int fd = open(temp_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return NULL;
    FILE *f = fdopen(fd, "wb");
    if (!f) {
        close(fd);
        unlink(temp_path);
    }
    return f;
#endif
}

/* Atomically publishes temp_path to final_path without ever overwriting an existing destination (TOCTOU-safe) */
static int atomic_publish_file(const char *temp_path, const char *final_path) {
#ifdef _WIN32
    /* Without MOVEFILE_REPLACE_EXISTING, Windows fails atomically if final_path already exists */
    return MoveFileExA(temp_path, final_path, 0) ? 0 : -1;
#else
    /* link() fails atomically with EEXIST if final_path was created concurrently */
    if (link(temp_path, final_path) != 0) {
        return -1;
    }
    unlink(temp_path);
    return 0;
#endif
}

static int file_random_bytes(uint8_t *buf, size_t len) {
#ifdef _WIN32
    return (BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) ? 0 : -1;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t r = fread(buf, 1, len, f);
    fclose(f);
    return (r == len) ? 0 : -1;
#endif
}

/* Creates an exclusive temporary file with a 64-bit random suffix (<output_path>.tmp.<16hex>) */
static int open_unique_temp_file(const char *output_path, char *temp_path, size_t temp_path_size, FILE **out_fp) {
    uint8_t rnd[8];
    if (file_random_bytes(rnd, sizeof(rnd)) != 0) {
        return ECHO6_ERR_RNG_FAILED;
    }

    char hex[17];
    for (int i = 0; i < 8; i++) {
        snprintf(hex + (i * 2), 3, "%02x", rnd[i]);
    }
    hex[16] = '\0';

    if (snprintf(temp_path, temp_path_size, "%s.tmp.%s", output_path, hex) >= (int)temp_path_size) {
        return ECHO6_ERR_INVALID_ARG;
    }

    FILE *fp = open_exclusive_temp(temp_path);
    if (!fp) {
        return ECHO6_ERR_IO_FAILED;
    }

    *out_fp = fp;
    return ECHO6_OK;
}

static void store64_le(uint8_t dst[8], uint64_t v) {
    for (int i = 0; i < 8; i++) dst[i] = (uint8_t)((v >> (i * 8)) & 0xFF);
}

static void store32_le_f(uint8_t dst[4], uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFF);
    dst[1] = (uint8_t)((v >> 8) & 0xFF);
    dst[2] = (uint8_t)((v >> 16) & 0xFF);
    dst[3] = (uint8_t)((v >> 24) & 0xFF);
}

static uint32_t load32_le_f(const uint8_t src[4]) {
    return ((uint32_t)src[0]) | ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) | ((uint32_t)src[3] << 24);
}

/* Computes the HMAC tag for a chunk: HMAC(mac_key, header[34B] || chunk_idx[8B] || is_final[1B] || chunk_len[4B] || ciphertext) */
static void compute_chunk_tag(
    const uint8_t mac_key[32],
    const uint8_t header[ECHO6_HEADER_SIZE],
    uint64_t chunk_index,
    uint8_t is_final,
    const uint8_t *ciphertext,
    uint32_t chunk_len,
    uint8_t *scratch_mac_buf,
    uint8_t out_tag[ECHO6_TAG_SIZE]
) {
    size_t meta_len = ECHO6_HEADER_SIZE + 8 + 1 + 4; /* 47 bytes */
    memcpy(scratch_mac_buf, header, ECHO6_HEADER_SIZE);
    store64_le(scratch_mac_buf + ECHO6_HEADER_SIZE, chunk_index);
    scratch_mac_buf[ECHO6_HEADER_SIZE + 8] = is_final;
    store32_le_f(scratch_mac_buf + ECHO6_HEADER_SIZE + 9, chunk_len);

    if (chunk_len > 0) {
        memcpy(scratch_mac_buf + meta_len, ciphertext, chunk_len);
    }

    echo6_hmac_sha256(mac_key, 32, scratch_mac_buf, meta_len + chunk_len, out_tag);
}

ECHO6_API int echo6_encrypt_file(
    const char *password,
    uint32_t iterations,
    const char *input_path,
    const char *output_path
) {
    if (!password || !input_path || !output_path) return ECHO6_ERR_INVALID_ARG;
    if (is_same_physical_file(input_path, output_path)) {
        return ECHO6_ERR_INVALID_ARG;
    }
    if (destination_exists(output_path)) {
        return ECHO6_ERR_INVALID_ARG;
    }
    size_t pass_len = strlen(password);
    if (pass_len < ECHO6_MIN_PASS_LEN) return ECHO6_ERR_WEAK_PASS;
    if (iterations == 0) iterations = ECHO6_DEFAULT_ITERS;

    if (iterations < ECHO6_MIN_ITERS || iterations > ECHO6_MAX_ITERS) {
        return ECHO6_ERR_INVALID_ARG;
    }

    FILE *fin = fopen(input_path, "rb");
    if (!fin) return ECHO6_ERR_IO_FAILED;

    char temp_path[4096];
    FILE *fout = NULL;
    int tmp_err = open_unique_temp_file(output_path, temp_path, sizeof(temp_path), &fout);
    if (tmp_err != ECHO6_OK) {
        fclose(fin);
        return tmp_err;
    }

    uint8_t salt[ECHO6_SALT_SIZE], nonce[ECHO6_NONCE_SIZE];
    if (file_random_bytes(salt, sizeof(salt)) != 0 ||
        file_random_bytes(nonce, sizeof(nonce)) != 0) {
        fclose(fin);
        fclose(fout);
        remove(temp_path);
        return ECHO6_ERR_RNG_FAILED;
    }

    uint8_t master_key[64];
    echo6_pbkdf2_sha256((const uint8_t *)password, pass_len, salt, sizeof(salt), iterations, master_key, sizeof(master_key));
    const uint8_t *enc_key = master_key;
    const uint8_t *mac_key = master_key + 32;

    uint8_t header[ECHO6_HEADER_SIZE];
    memcpy(header, "ECHO6F", 6);
    store32_le_f(header + 6, iterations);
    memcpy(header + 10, salt, ECHO6_SALT_SIZE);
    memcpy(header + 26, nonce, ECHO6_NONCE_SIZE);

    if (fwrite(header, 1, ECHO6_HEADER_SIZE, fout) != ECHO6_HEADER_SIZE) {
        echo6_wipe(master_key, sizeof(master_key));
        fclose(fin);
        fclose(fout);
        remove(temp_path);
        return ECHO6_ERR_IO_FAILED;
    }

    uint8_t *in_buf = (uint8_t *)malloc(ECHO6_FILE_CHUNK_SIZE);
    uint8_t *out_buf = (uint8_t *)malloc(ECHO6_FILE_CHUNK_SIZE);
    uint8_t *mac_buf = (uint8_t *)malloc(ECHO6_FILE_CHUNK_SIZE + 64);

    if (!in_buf || !out_buf || !mac_buf) {
        free(in_buf); free(out_buf); free(mac_buf);
        echo6_wipe(master_key, sizeof(master_key));
        fclose(fin); fclose(fout); remove(temp_path);
        return ECHO6_ERR_INVALID_ARG;
    }

    uint64_t chunk_index = 0;
    uint64_t block_counter = 1;
    int status = ECHO6_OK;

    while (1) {
        size_t n = fread(in_buf, 1, ECHO6_FILE_CHUNK_SIZE, fin);
        if (ferror(fin)) {
            status = ECHO6_ERR_IO_FAILED;
            break;
        }

        /* Check if the exact end of the file has been reached */
        int next_ch = fgetc(fin);
        uint8_t is_final = (next_ch == EOF) ? 1 : 0;
        if (next_ch != EOF) ungetc(next_ch, fin);

        if (n > 0) {
            echo6_xor_stream(enc_key, block_counter, nonce, in_buf, out_buf, n);
            block_counter += (n + ECHO6_BLOCK_SIZE - 1) / ECHO6_BLOCK_SIZE;
        }

        uint8_t frame_meta[5]; /* [4B chunk_len | 1B is_final] */
        store32_le_f(frame_meta, (uint32_t)n);
        frame_meta[4] = is_final;

        uint8_t tag[ECHO6_TAG_SIZE];
        compute_chunk_tag(mac_key, header, chunk_index, is_final, out_buf, (uint32_t)n, mac_buf, tag);

        if (fwrite(frame_meta, 1, 5, fout) != 5 ||
            (n > 0 && fwrite(out_buf, 1, n, fout) != n) ||
            fwrite(tag, 1, ECHO6_TAG_SIZE, fout) != ECHO6_TAG_SIZE) {
            status = ECHO6_ERR_IO_FAILED;
            break;
        }

        chunk_index++;
        if (is_final) break;
    }

    echo6_wipe(in_buf, ECHO6_FILE_CHUNK_SIZE);
    echo6_wipe(out_buf, ECHO6_FILE_CHUNK_SIZE);
    echo6_wipe(mac_buf, ECHO6_FILE_CHUNK_SIZE + 64);
    echo6_wipe(master_key, sizeof(master_key));
    free(in_buf); free(out_buf); free(mac_buf);
    fclose(fin);
    if (fclose(fout) != 0 && status == ECHO6_OK) {
        status = ECHO6_ERR_IO_FAILED;
    }

    if (status != ECHO6_OK) {
        remove(temp_path);
        return status;
    }

    if (atomic_publish_file(temp_path, output_path) != 0) {
        remove(temp_path);
        return ECHO6_ERR_IO_FAILED;
    }
    return ECHO6_OK;
}

ECHO6_API int echo6_decrypt_file(
    const char *password,
    const char *input_path,
    const char *output_path
) {
    if (!password || !input_path || !output_path) return ECHO6_ERR_INVALID_ARG;
    if (is_same_physical_file(input_path, output_path)) {
        return ECHO6_ERR_INVALID_ARG;
    }
    if (destination_exists(output_path)) {
        return ECHO6_ERR_INVALID_ARG;
    }
    size_t pass_len = strlen(password);
    if (pass_len < ECHO6_MIN_PASS_LEN) return ECHO6_ERR_WEAK_PASS;

    FILE *fin = fopen(input_path, "rb");
    if (!fin) return ECHO6_ERR_IO_FAILED;

    uint8_t header[ECHO6_HEADER_SIZE];
    if (fread(header, 1, ECHO6_HEADER_SIZE, fin) != ECHO6_HEADER_SIZE ||
        memcmp(header, "ECHO6F", 6) != 0) {
        fclose(fin);
        return ECHO6_ERR_BAD_FORMAT;
    }

    uint32_t iterations = load32_le_f(header + 6);
    if (iterations < ECHO6_MIN_ITERS || iterations > ECHO6_MAX_ITERS) {
        fclose(fin);
        return ECHO6_ERR_BAD_FORMAT;
    }

    const uint8_t *salt = header + 10;
    const uint8_t *nonce = header + 26;

    char temp_path[4096];
    FILE *fout = NULL;
    int tmp_err = open_unique_temp_file(output_path, temp_path, sizeof(temp_path), &fout);
    if (tmp_err != ECHO6_OK) {
        fclose(fin);
        return tmp_err;
    }

    uint8_t master_key[64];
    echo6_pbkdf2_sha256((const uint8_t *)password, pass_len, salt, ECHO6_SALT_SIZE, iterations, master_key, sizeof(master_key));
    const uint8_t *enc_key = master_key;
    const uint8_t *mac_key = master_key + 32;

    uint8_t *in_buf = (uint8_t *)malloc(ECHO6_FILE_CHUNK_SIZE);
    uint8_t *out_buf = (uint8_t *)malloc(ECHO6_FILE_CHUNK_SIZE);
    uint8_t *mac_buf = (uint8_t *)malloc(ECHO6_FILE_CHUNK_SIZE + 64);

    if (!in_buf || !out_buf || !mac_buf) {
        free(in_buf); free(out_buf); free(mac_buf);
        echo6_wipe(master_key, sizeof(master_key));
        fclose(fin); fclose(fout); remove(temp_path);
        return ECHO6_ERR_INVALID_ARG;
    }

    uint64_t chunk_index = 0;
    uint64_t block_counter = 1;
    int status = ECHO6_OK;

    while (1) {
        uint8_t frame_meta[5];
        if (fread(frame_meta, 1, 5, fin) != 5) {
            status = ECHO6_ERR_BAD_FORMAT;
            break;
        }

        uint32_t chunk_len = load32_le_f(frame_meta);
        uint8_t is_final = frame_meta[4];

        if (chunk_len > ECHO6_FILE_CHUNK_SIZE || (is_final != 0 && is_final != 1)) {
            status = ECHO6_ERR_BAD_FORMAT;
            break;
        }

        if (chunk_len > 0 && fread(in_buf, 1, chunk_len, fin) != chunk_len) {
            status = ECHO6_ERR_BAD_FORMAT;
            break;
        }

        uint8_t received_tag[ECHO6_TAG_SIZE];
        if (fread(received_tag, 1, ECHO6_TAG_SIZE, fin) != ECHO6_TAG_SIZE) {
            status = ECHO6_ERR_BAD_FORMAT;
            break;
        }

        uint8_t expected_tag[ECHO6_TAG_SIZE];
        compute_chunk_tag(mac_key, header, chunk_index, is_final, in_buf, chunk_len, mac_buf, expected_tag);

        if (chunk_len > 0) {
            echo6_xor_stream(enc_key, block_counter, nonce, in_buf, out_buf, chunk_len);
            block_counter += (chunk_len + ECHO6_BLOCK_SIZE - 1) / ECHO6_BLOCK_SIZE;
        }

        if (echo6_ct_memcmp(received_tag, expected_tag, ECHO6_TAG_SIZE) != 0) {
            status = ECHO6_ERR_AUTH_FAILED;
            break;
        }

        if (chunk_len > 0 && fwrite(out_buf, 1, chunk_len, fout) != chunk_len) {
            status = ECHO6_ERR_IO_FAILED;
            break;
        }

        chunk_index++;
        if (is_final) {
            /* Ensure no trailing garbage data remains after the final chunk */
            if (fgetc(fin) != EOF) status = ECHO6_ERR_BAD_FORMAT;
            break;
        }
    }

    echo6_wipe(in_buf, ECHO6_FILE_CHUNK_SIZE);
    echo6_wipe(out_buf, ECHO6_FILE_CHUNK_SIZE);
    echo6_wipe(mac_buf, ECHO6_FILE_CHUNK_SIZE + 64);
    echo6_wipe(master_key, sizeof(master_key));
    free(in_buf); free(out_buf); free(mac_buf);
    fclose(fin);
    if (fclose(fout) != 0 && status == ECHO6_OK) {
        status = ECHO6_ERR_IO_FAILED;
    }

    if (status != ECHO6_OK) {
        remove(temp_path);
        return status;
    }

    if (atomic_publish_file(temp_path, output_path) != 0) {
        remove(temp_path);
        return ECHO6_ERR_IO_FAILED;
    }
    return ECHO6_OK;
}

#define ECHO6_FILE_KEY_MAGIC "ECHO6FK\x01"

ECHO6_API int echo6_encrypt_file_key(
    const uint8_t master_key[ECHO6_MASTER_KEY_SIZE],
    const char *input_path,
    const char *output_path
) {
    if (!master_key || !input_path || !output_path) return ECHO6_ERR_INVALID_ARG;
    if (is_same_physical_file(input_path, output_path)) return ECHO6_ERR_INVALID_ARG;
    if (destination_exists(output_path)) {
        return ECHO6_ERR_INVALID_ARG;
    }

    uint8_t base_nonce[ECHO6_NONCE_SIZE];
    if (file_random_bytes(base_nonce, sizeof(base_nonce)) != 0) {
        return ECHO6_ERR_RNG_FAILED;
    }

    FILE *fin = fopen(input_path, "rb");
    if (!fin) return ECHO6_ERR_IO_FAILED;

    char temp_path[4096];
    FILE *fout = NULL;
    int tmp_err = open_unique_temp_file(output_path, temp_path, sizeof(temp_path), &fout);
    if (tmp_err != ECHO6_OK) {
        fclose(fin);
        return tmp_err;
    }

    /* 34-byte header matching ECHO6_HEADER_SIZE: magic (8B) || zeroed KDF field (18B) || nonce (8B) */
    uint8_t header[ECHO6_HEADER_SIZE] = {0};
    memcpy(header, ECHO6_FILE_KEY_MAGIC, 8);
    memcpy(header + 26, base_nonce, ECHO6_NONCE_SIZE);

    if (fwrite(header, 1, sizeof(header), fout) != sizeof(header)) {
        fclose(fin);
        fclose(fout);
        remove(temp_path);
        return ECHO6_ERR_IO_FAILED;
    }

    const uint8_t *enc_key = master_key;
    const uint8_t *mac_key = master_key + 32;

    uint8_t *in_buf  = (uint8_t *)malloc(ECHO6_FILE_CHUNK_SIZE);
    uint8_t *out_buf = (uint8_t *)malloc(ECHO6_FILE_CHUNK_SIZE);
    uint8_t *mac_buf = (uint8_t *)malloc(ECHO6_HEADER_SIZE + 13 + ECHO6_FILE_CHUNK_SIZE);
    if (!in_buf || !out_buf || !mac_buf) {
        free(in_buf); free(out_buf); free(mac_buf);
        fclose(fin); fclose(fout);
        remove(temp_path);
        return ECHO6_ERR_IO_FAILED;
    }

    uint64_t chunk_idx = 0;
    const uint64_t blocks_per_chunk = ECHO6_FILE_CHUNK_SIZE / 64;
    int status = ECHO6_OK;

    while (1) {
        size_t n = fread(in_buf, 1, ECHO6_FILE_CHUNK_SIZE, fin);
        int is_eof = feof(fin);
        if (ferror(fin)) { status = ECHO6_ERR_IO_FAILED; break; }

        uint8_t is_final = 0;
        if (is_eof || n < ECHO6_FILE_CHUNK_SIZE) {
            is_final = 1;
        } else {
            int next_c = fgetc(fin);
            if (next_c == EOF) {
                is_final = 1;
            } else {
                ungetc(next_c, fin);
            }
        }

        if (n > 0) {
            uint64_t counter = 1 + (chunk_idx * blocks_per_chunk);
            echo6_xor_stream(enc_key, counter, base_nonce, in_buf, out_buf, n);
        }

        uint8_t tag[ECHO6_TAG_SIZE];
        compute_chunk_tag(mac_key, header, chunk_idx, is_final, out_buf, (uint32_t)n, mac_buf, tag);

        uint8_t meta[5];
        store32_le_f(meta, (uint32_t)n);
        meta[4] = is_final;

        if (fwrite(meta, 1, 5, fout) != 5 ||
            (n > 0 && fwrite(out_buf, 1, n, fout) != n) ||
            fwrite(tag, 1, ECHO6_TAG_SIZE, fout) != ECHO6_TAG_SIZE) {
            status = ECHO6_ERR_IO_FAILED;
            break;
        }

        chunk_idx++;
        if (is_final) break;
    }

    echo6_wipe(in_buf, ECHO6_FILE_CHUNK_SIZE);
    echo6_wipe(out_buf, ECHO6_FILE_CHUNK_SIZE);
    echo6_wipe(mac_buf, ECHO6_HEADER_SIZE + 13 + ECHO6_FILE_CHUNK_SIZE);
    free(in_buf);
    free(out_buf);
    free(mac_buf);
    fclose(fin);
    if (fclose(fout) != 0 && status == ECHO6_OK) {
        status = ECHO6_ERR_IO_FAILED;
    }

    if (status != ECHO6_OK) {
        remove(temp_path);
        return status;
    }

    if (atomic_publish_file(temp_path, output_path) != 0) {
        remove(temp_path);
        return ECHO6_ERR_IO_FAILED;
    }
    return ECHO6_OK;
}

ECHO6_API int echo6_decrypt_file_key(
    const uint8_t master_key[ECHO6_MASTER_KEY_SIZE],
    const char *input_path,
    const char *output_path
) {
    if (!master_key || !input_path || !output_path) return ECHO6_ERR_INVALID_ARG;
    if (is_same_physical_file(input_path, output_path)) return ECHO6_ERR_INVALID_ARG;
    if (destination_exists(output_path)) {
        return ECHO6_ERR_INVALID_ARG;
    }

    FILE *fin = fopen(input_path, "rb");
    if (!fin) return ECHO6_ERR_IO_FAILED;

    uint8_t header[ECHO6_HEADER_SIZE];
    if (fread(header, 1, sizeof(header), fin) != sizeof(header) ||
        memcmp(header, ECHO6_FILE_KEY_MAGIC, 8) != 0) {
        fclose(fin);
        return ECHO6_ERR_BAD_FORMAT;
    }

    const uint8_t *base_nonce = header + 26;
    const uint8_t *enc_key    = master_key;
    const uint8_t *mac_key    = master_key + 32;

    char temp_path[4096];
    FILE *fout = NULL;
    int tmp_err = open_unique_temp_file(output_path, temp_path, sizeof(temp_path), &fout);
    if (tmp_err != ECHO6_OK) {
        fclose(fin);
        return tmp_err;
    }

    uint8_t *in_buf  = (uint8_t *)malloc(ECHO6_FILE_CHUNK_SIZE);
    uint8_t *out_buf = (uint8_t *)malloc(ECHO6_FILE_CHUNK_SIZE);
    uint8_t *mac_buf = (uint8_t *)malloc(ECHO6_HEADER_SIZE + 13 + ECHO6_FILE_CHUNK_SIZE);
    if (!in_buf || !out_buf || !mac_buf) {
        free(in_buf); free(out_buf); free(mac_buf);
        fclose(fin); fclose(fout);
        remove(temp_path);
        return ECHO6_ERR_IO_FAILED;
    }

    uint64_t chunk_idx = 0;
    const uint64_t blocks_per_chunk = ECHO6_FILE_CHUNK_SIZE / 64;
    int status = ECHO6_OK;
    int saw_final = 0;

    while (1) {
        uint8_t meta[5];
        size_t m = fread(meta, 1, 5, fin);
        if (m == 0 && feof(fin)) break;
        if (m != 5) { status = ECHO6_ERR_BAD_FORMAT; break; }

        uint32_t chunk_len = load32_le_f(meta);
        uint8_t is_final = meta[4];

        if (chunk_len > ECHO6_FILE_CHUNK_SIZE || (is_final != 0 && is_final != 1)) {
            status = ECHO6_ERR_BAD_FORMAT;
            break;
        }

        if (chunk_len > 0 && fread(in_buf, 1, chunk_len, fin) != chunk_len) {
            status = ECHO6_ERR_BAD_FORMAT;
            break;
        }

        uint8_t received_tag[ECHO6_TAG_SIZE];
        if (fread(received_tag, 1, ECHO6_TAG_SIZE, fin) != ECHO6_TAG_SIZE) {
            status = ECHO6_ERR_BAD_FORMAT;
            break;
        }

        uint8_t expected_tag[ECHO6_TAG_SIZE];
        compute_chunk_tag(mac_key, header, chunk_idx, is_final, in_buf, chunk_len, mac_buf, expected_tag);

        if (chunk_len > 0) {
            uint64_t counter = 1 + (chunk_idx * blocks_per_chunk);
            echo6_xor_stream(enc_key, counter, base_nonce, in_buf, out_buf, chunk_len);
        }

        int auth_ok = (echo6_ct_memcmp(received_tag, expected_tag, ECHO6_TAG_SIZE) == 0);
        echo6_wipe(expected_tag, sizeof(expected_tag));

        if (!auth_ok) {
            status = ECHO6_ERR_AUTH_FAILED;
            break;
        }

        if (chunk_len > 0 && fwrite(out_buf, 1, chunk_len, fout) != chunk_len) {
            status = ECHO6_ERR_IO_FAILED;
            break;
        }

        chunk_idx++;
        if (is_final) {
            saw_final = 1;
            if (fgetc(fin) != EOF) status = ECHO6_ERR_BAD_FORMAT;
            break;
        }
    }

    if (status == ECHO6_OK && !saw_final) {
        status = ECHO6_ERR_BAD_FORMAT;
    }

    echo6_wipe(in_buf, ECHO6_FILE_CHUNK_SIZE);
    echo6_wipe(out_buf, ECHO6_FILE_CHUNK_SIZE);
    echo6_wipe(mac_buf, ECHO6_HEADER_SIZE + 13 + ECHO6_FILE_CHUNK_SIZE);
    free(in_buf);
    free(out_buf);
    free(mac_buf);
    fclose(fin);
    if (fclose(fout) != 0 && status == ECHO6_OK) {
        status = ECHO6_ERR_IO_FAILED;
    }

    if (status != ECHO6_OK) {
        remove(temp_path);
        return status;
    }

    if (atomic_publish_file(temp_path, output_path) != 0) {
        remove(temp_path);
        return ECHO6_ERR_IO_FAILED;
    }
    return ECHO6_OK;
}