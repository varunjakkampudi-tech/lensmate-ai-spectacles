# Host tests for LensMate firmware pure logic. No ESP-IDF, no downloads.
# Usage: make -C firmware/host-tests        (build + run)
#        make -C firmware/host-tests clean
CC ?= cc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O1 -g
CORE := ../components/lm_core
CPPFLAGS += -I$(CORE)/include

# All lm_core sources compile on host: hardware paths are behind
# #ifdef ESP_PLATFORM and return LM_ERR_NOT_SUPPORTED here.
SRCS := test_main.c $(wildcard $(CORE)/src/*.c)
BIN := lm_host_tests

.PHONY: all run clean
all: run

$(BIN): $(SRCS) $(wildcard $(CORE)/include/*.h)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(SRCS)

run: $(BIN)
	./$(BIN)

clean:
	rm -f $(BIN)
