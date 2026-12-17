# Host tests for LensMate firmware pure logic. No ESP-IDF, no downloads.
# Usage: make -C firmware/host-tests        (build + run)
#        make -C firmware/host-tests clean
CC ?= cc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O1 -g
CORE := ../components/lm_core
CPPFLAGS += -I$(CORE)/include

# All lm_core sources compile on host: hardware paths are behind
# #ifdef ESP_PLATFORM and return LM_ERR_NOT_SUPPORTED here.
SRCS := test_main.c test_protocol.c $(wildcard $(CORE)/src/*.c)
BIN := lm_host_tests
CRYPTO_BIN := lm_crypto_vector_tests

# Cross-language vectors (vectors/): generated from the JS protocol by
# vectors/generate-vectors.mjs; --check fails if the fixtures drift.
# The crypto vector binary proves seal/open/sign/verify byte equality
# through a TEST-ONLY OpenSSL backend (test_crypto_openssl.c, never
# linked into firmware). It builds only when OpenSSL headers are
# present; otherwise it is skipped loudly, not silently.
HAVE_OPENSSL := $(shell printf '#include <openssl/evp.h>\n' | \
	$(CC) -E -x c - >/dev/null 2>&1 && echo yes)
HAVE_NODE := $(shell command -v node >/dev/null 2>&1 && echo yes)

.PHONY: all run clean vectors-check
all: run

$(BIN): $(SRCS) test_protocol.h vectors/protocol_vectors.h \
		$(wildcard $(CORE)/include/*.h)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(SRCS)

$(CRYPTO_BIN): test_crypto_openssl.c vectors/protocol_vectors.h \
		$(wildcard $(CORE)/src/*.c) $(wildcard $(CORE)/include/*.h)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ test_crypto_openssl.c \
		$(wildcard $(CORE)/src/*.c) -lcrypto

vectors-check:
ifeq ($(HAVE_NODE),yes)
	node vectors/generate-vectors.mjs --check
else
	@echo "SKIP: node not found; JS vector drift check not run"
endif

run: $(BIN) vectors-check
	./$(BIN)
ifeq ($(HAVE_OPENSSL),yes)
	$(MAKE) --no-print-directory $(CRYPTO_BIN)
	./$(CRYPTO_BIN)
else
	@echo "SKIP: OpenSSL headers not found; crypto vector tests not run"
endif

clean:
	rm -f $(BIN) $(CRYPTO_BIN)
