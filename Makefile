CC ?= gcc
PYTHON ?= python3
CFLAGS = -O3 -march=native -fPIC -Wall -Wextra -Icore/include
AEAD_CFLAGS = -O3 -fPIC -Wall -Wextra -Icore/include
LDFLAGS ?=
BUILD_DIR = build
PREFIX ?= /usr/local

UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)

ifeq ($(UNAME_S),Darwin)
	LIB_NAME = libecho6.dylib
	LDFLAGS += -Wl,-install_name,$(PREFIX)/lib/$(LIB_NAME)
else
	LIB_NAME = libecho6.so
endif

# Isolate SHA-NI from VEX/AVX encoding on x86_64 to prevent AVX/SSE transition penalties
ifeq ($(filter $(UNAME_M),x86_64 amd64),$(UNAME_M))
	AEAD_CFLAGS += -msse4.1 -msha -mno-avx -mno-avx2
else
	AEAD_CFLAGS += -march=native
endif

HEADERS = $(wildcard core/include/*.h)
AEAD_OBJ = $(BUILD_DIR)/echo6_aead.o
COMMON_OBJS = core/src/echo6.c $(AEAD_OBJ)

.PHONY: all clean test install install-python

all: $(BUILD_DIR)/$(LIB_NAME) $(BUILD_DIR)/test_kat $(BUILD_DIR)/bench_echo6 $(BUILD_DIR)/audit_echo6 $(BUILD_DIR)/test_pq

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(AEAD_OBJ): core/src/echo6_aead.c $(HEADERS) | $(BUILD_DIR)
	$(CC) $(AEAD_CFLAGS) -c $< -o $@

$(BUILD_DIR)/$(LIB_NAME): $(COMMON_OBJS) core/src/echo6_file.c core/src/echo6_pq.c $(HEADERS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -shared $(LDFLAGS) -o $@ $(COMMON_OBJS) core/src/echo6_file.c core/src/echo6_pq.c

$(BUILD_DIR)/test_kat: tests/c/test_kat.c core/src/echo6.c $(HEADERS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ tests/c/test_kat.c core/src/echo6.c

$(BUILD_DIR)/bench_echo6: tests/c/bench_echo6.c core/src/echo6.c $(HEADERS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ tests/c/bench_echo6.c core/src/echo6.c

$(BUILD_DIR)/audit_echo6: tests/c/audit_echo6.c $(COMMON_OBJS) $(HEADERS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ tests/c/audit_echo6.c $(COMMON_OBJS)

$(BUILD_DIR)/test_pq: tests/c/test_pq.c $(COMMON_OBJS) core/src/echo6_pq.c $(HEADERS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ tests/c/test_pq.c $(COMMON_OBJS) core/src/echo6_pq.c

install: $(BUILD_DIR)/$(LIB_NAME)
	mkdir -p $(PREFIX)/include $(PREFIX)/lib
	cp core/include/*.h $(PREFIX)/include/
	cp $(BUILD_DIR)/$(LIB_NAME) $(PREFIX)/lib/
	-ldconfig 2>/dev/null || true
	@echo "[OK] Installed C headers and $(LIB_NAME) to $(PREFIX) (compile anywhere with: gcc app.c -lecho6)"

install-python: $(BUILD_DIR)/$(LIB_NAME)
	cp $(BUILD_DIR)/$(LIB_NAME) bindings/python/$(LIB_NAME)
	$(PYTHON) -m pip install .

test: $(BUILD_DIR)/$(LIB_NAME) $(BUILD_DIR)/test_kat $(BUILD_DIR)/audit_echo6 $(BUILD_DIR)/test_pq
	cp $(BUILD_DIR)/$(LIB_NAME) bindings/python/$(LIB_NAME)
	./$(BUILD_DIR)/test_kat
	./$(BUILD_DIR)/audit_echo6
	./$(BUILD_DIR)/test_pq
	$(PYTHON) tests/python/test_python.py
	$(PYTHON) tests/python/test_session.py
	$(PYTHON) tests/python/test_file.py
	$(PYTHON) tests/python/test_pq.py

clean:
	rm -rf $(BUILD_DIR) bindings/python/*.so bindings/python/*.dylib *.egg-info