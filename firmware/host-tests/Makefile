# Host tests for LensMate firmware pure logic. No ESP-IDF, no downloads.
# Usage: make -C firmware/host-tests        (build + run)
#        make -C firmware/host-tests clean
CC ?= cc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O1 -g
CORE := ../components/lm_core
CPPFLAGS += -I$(CORE)/include

# All lm_core sources compile on host: hardware paths are behind
# #ifdef ESP_PLATFORM and return LM_ERR_NOT_SUPPORTED here.
SRCS := test_main.c test_protocol.c test_json_validate.c test_boundaries.c \
	test_media_transfer.c test_provisioning.c \
	test_audio_codec_pairing.c test_pairing_flow.c \
	test_media_negotiation.c \
	$(wildcard $(CORE)/src/*.c)
BIN := lm_host_tests
CRYPTO_BIN := lm_crypto_vector_tests
PROTOCOL_BIN := lm_protocol_layer_tests
SODIUM_BIN := lm_ed25519_sodium_tests
OPUS_BIN := lm_opus_backend_tests

# Cross-language vectors (vectors/): generated from the JS protocol by
# vectors/generate-vectors.mjs; --check fails if the fixtures drift.
# The crypto vector binary proves seal/open/sign/verify byte equality
# through a TEST-ONLY OpenSSL backend (test_crypto_openssl.c, never
# linked into firmware). It builds only when OpenSSL headers are
# present; otherwise it is skipped loudly, not silently.
HAVE_OPENSSL := $(shell printf '#include <openssl/evp.h>\n' | \
	$(CC) -E -x c - >/dev/null 2>&1 && echo yes)
# Production Ed25519 glue (lm_ed25519_sodium.c) against system
# libsodium, when installed. Only this binary opts in via
# -DLM_ED25519_USE_LIBSODIUM=1; other host binaries keep the
# fail-closed stub even on machines with libsodium present.
HAVE_LIBSODIUM := $(shell printf '#include <sodium.h>\n' | \
	$(CC) -E -x c - >/dev/null 2>&1 && echo yes)
# Production Opus adapter (lm_opus_backend.c) against system
# libopus, when installed. Only this binary opts in via
# -DLM_OPUS_USE_COMPONENT=1; other host binaries keep the
# fail-closed stub even on machines with libopus present, exactly
# like the libsodium binary above. Header may be <opus/opus.h>
# (upstream layout) or <opus.h> (flattened include dir).
HAVE_OPUS := $(shell (printf '#include <opus/opus.h>\n' | \
	$(CC) -E -x c - >/dev/null 2>&1 || \
	printf '#include <opus.h>\n' | \
	$(CC) -E -x c - >/dev/null 2>&1) && echo yes)
HAVE_NODE := $(shell command -v node >/dev/null 2>&1 && echo yes)

.PHONY: all run clean vectors-check
all: run

$(BIN): $(SRCS) test_protocol.h test_json_validate.h test_boundaries.h \
		test_media_transfer.h test_provisioning.h \
	test_audio_codec_pairing.h test_pairing_flow.h \
	test_media_negotiation.h \
		vectors/protocol_vectors.h \
		$(wildcard $(CORE)/include/*.h)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(SRCS)

$(CRYPTO_BIN): test_crypto_openssl.c vectors/protocol_vectors.h \
		$(wildcard $(CORE)/src/*.c) $(wildcard $(CORE)/include/*.h)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ test_crypto_openssl.c \
		$(wildcard $(CORE)/src/*.c) -lcrypto

# Protocol-layer integration tests: simulated phone peer over a fake
# transport, same TEST-ONLY OpenSSL backend pattern as CRYPTO_BIN.
$(PROTOCOL_BIN): test_protocol_layer.c vectors/protocol_vectors.h \
		$(wildcard $(CORE)/src/*.c) $(wildcard $(CORE)/include/*.h)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ test_protocol_layer.c \
		$(wildcard $(CORE)/src/*.c) -lcrypto

$(SODIUM_BIN): test_ed25519_sodium.c vectors/protocol_vectors.h \
		$(wildcard $(CORE)/src/*.c) $(wildcard $(CORE)/include/*.h) \
		$(CORE)/src/lm_ed25519_sodium.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -DLM_ED25519_USE_LIBSODIUM=1 -o $@ \
		test_ed25519_sodium.c $(wildcard $(CORE)/src/*.c) -lsodium

$(OPUS_BIN): test_opus_backend.c \
		$(wildcard $(CORE)/src/*.c) $(wildcard $(CORE)/include/*.h) \
		$(CORE)/src/lm_opus_backend.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -DLM_OPUS_USE_COMPONENT=1 -o $@ \
		test_opus_backend.c $(wildcard $(CORE)/src/*.c) -lopus -lm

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
	$(MAKE) --no-print-directory $(PROTOCOL_BIN)
	./$(PROTOCOL_BIN)
else
	@echo "SKIP: OpenSSL headers not found; crypto vector/protocol-layer tests not run"
endif
ifeq ($(HAVE_LIBSODIUM),yes)
	$(MAKE) --no-print-directory $(SODIUM_BIN)
	./$(SODIUM_BIN)
else
	@echo "SKIP: libsodium headers not found; Ed25519 glue tests not run"
endif
ifeq ($(HAVE_OPUS),yes)
	$(MAKE) --no-print-directory $(OPUS_BIN)
	./$(OPUS_BIN)
else
	@echo "SKIP: libopus headers not found; Opus backend tests not run"
endif

clean:
	rm -f $(BIN) $(CRYPTO_BIN) $(PROTOCOL_BIN) $(SODIUM_BIN) $(OPUS_BIN)
