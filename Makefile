CC ?= gcc
CFLAGS = -O3 -march=native -fPIC -Wall -Wextra -Icore/include
BUILD_DIR = build

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
	LIB_NAME = libecho6.dylib
else
	LIB_NAME = libecho6.so
endif

SRCS = core/src/echo6.c core/src/echo6_aead.c core/src/echo6_file.c core/src/echo6_pq.c

.PHONY: all clean test

all: $(BUILD_DIR)/$(LIB_NAME) $(BUILD_DIR)/test_kat $(BUILD_DIR)/bench_echo6 $(BUILD_DIR)/audit_echo6

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/$(LIB_NAME): $(SRCS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -shared -o $@ $(SRCS)

$(BUILD_DIR)/test_kat: tests/c/test_kat.c core/src/echo6.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $^

$(BUILD_DIR)/bench_echo6: tests/c/bench_echo6.c core/src/echo6.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $^

$(BUILD_DIR)/audit_echo6: tests/c/audit_echo6.c core/src/echo6.c core/src/echo6_aead.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $^

test: all
	./$(BUILD_DIR)/test_kat
	./$(BUILD_DIR)/audit_echo6
	python3 tests/python/test_python.py
	python3 tests/python/test_session.py
	python3 tests/python/test_file.py
	python3 tests/python/test_pq.py
	$(BUILD_DIR)/test_pq: tests/c/test_pq.c core/src/echo6.c core/src/echo6_aead.c core/src/echo6_pq.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $^

clean:
	rm -rf $(BUILD_DIR)
