CC ?= gcc
CFLAGS = -O3 -march=native -fPIC -Wall -Wextra -Icore/include
AEAD_CFLAGS = -O3 -fPIC -Wall -Wextra -Icore/include
BUILD_DIR = build

UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)

ifeq ($(UNAME_S),Darwin)
	LIB_NAME = libecho6.dylib
else
	LIB_NAME = libecho6.so
endif

# Isolate SHA-NI from VEX/AVX encoding on x86_64 to prevent AVX/SSE transition penalties
ifeq ($(filter $(UNAME_M),x86_64 amd64),$(UNAME_M))
	AEAD_CFLAGS += -msse4.1 -msha -mno-avx -mno-avx2
else
	AEAD_CFLAGS += -march=native
endif

AEAD_OBJ = $(BUILD_DIR)/echo6_aead.o
COMMON_OBJS = core/src/echo6.c $(AEAD_OBJ)

.PHONY: all clean test

all: $(BUILD_DIR)/$(LIB_NAME) $(BUILD_DIR)/test_kat $(BUILD_DIR)/bench_echo6 $(BUILD_DIR)/audit_echo6 $(BUILD_DIR)/test_pq

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(AEAD_OBJ): core/src/echo6_aead.c | $(BUILD_DIR)
	$(CC) $(AEAD_CFLAGS) -c $< -o $@

$(BUILD_DIR)/$(LIB_NAME): $(COMMON_OBJS) core/src/echo6_file.c core/src/echo6_pq.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -shared -o $@ $^

$(BUILD_DIR)/test_kat: tests/c/test_kat.c core/src/echo6.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $^

$(BUILD_DIR)/bench_echo6: tests/c/bench_echo6.c core/src/echo6.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $^

$(BUILD_DIR)/audit_echo6: tests/c/audit_echo6.c $(COMMON_OBJS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $^

$(BUILD_DIR)/test_pq: tests/c/test_pq.c $(COMMON_OBJS) core/src/echo6_pq.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $^

test: all
	./$(BUILD_DIR)/test_kat
	./$(BUILD_DIR)/audit_echo6
	./$(BUILD_DIR)/test_pq
	python3 tests/python/test_python.py
	python3 tests/python/test_session.py
	python3 tests/python/test_file.py
	python3 tests/python/test_pq.py

clean:
	rm -rf $(BUILD_DIR)