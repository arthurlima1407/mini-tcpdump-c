# Makefile do projeto mini-tcpdump + ping
#
#   make        -> compila os testes
#   make test   -> compila e roda os testes
#   make asan   -> compila com AddressSanitizer + UBSan e roda os testes
#                  (-fno-sanitize-recover=all: qualquer erro encerra o
#                   programa com código != 0, então o make acusa a falha)
#   make clean  -> apaga a pasta build/

CC     = gcc
CFLAGS = -std=c11 -Wall -Wextra -Wpedantic -g -Iinclude
BUILD  = build

# Código do projeto que os testes usam (vai crescer a cada parte/marco)
SRC = src/hash.c
HDR = include/hash.h

all: $(BUILD)/test_hash

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/test_hash: tests/test_hash.c $(SRC) $(HDR) | $(BUILD)
	$(CC) $(CFLAGS) tests/test_hash.c $(SRC) -o $@

test: $(BUILD)/test_hash
	./$(BUILD)/test_hash

asan: | $(BUILD)
	$(CC) $(CFLAGS) -fsanitize=address,undefined -fno-sanitize-recover=all \
		-fno-omit-frame-pointer \
		tests/test_hash.c $(SRC) -o $(BUILD)/test_hash_asan
	./$(BUILD)/test_hash_asan

clean:
	rm -rf $(BUILD)

.PHONY: all test asan clean
