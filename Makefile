# Makefile do projeto mini-tcpdump + ping
#
#   make        -> compila o minidump e os testes
#   make test   -> compila e roda os testes
#   make asan   -> roda os testes com AddressSanitizer + UBSan
#                  (-fno-sanitize-recover=all: qualquer erro encerra o
#                   programa com codigo != 0, entao o make acusa a falha)
#   make clean  -> apaga a pasta build/

CC     = gcc
CFLAGS = -std=c11 -Wall -Wextra -Wpedantic -g -Iinclude
ASAN   = -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
BUILD  = build

HDR  = include/hash.h include/pcap.h tests/check.h

all: $(BUILD)/minidump $(BUILD)/test_hash $(BUILD)/test_pcap

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/minidump: src/main.c src/pcap.c $(HDR) | $(BUILD)
	$(CC) $(CFLAGS) src/main.c src/pcap.c -o $@

$(BUILD)/test_hash: tests/test_hash.c src/hash.c $(HDR) | $(BUILD)
	$(CC) $(CFLAGS) tests/test_hash.c src/hash.c -o $@

$(BUILD)/test_pcap: tests/test_pcap.c src/pcap.c $(HDR) | $(BUILD)
	$(CC) $(CFLAGS) tests/test_pcap.c src/pcap.c -o $@

test: $(BUILD)/test_hash $(BUILD)/test_pcap
	./$(BUILD)/test_hash
	./$(BUILD)/test_pcap

asan: | $(BUILD)
	$(CC) $(CFLAGS) $(ASAN) tests/test_hash.c src/hash.c -o $(BUILD)/test_hash_asan
	$(CC) $(CFLAGS) $(ASAN) tests/test_pcap.c src/pcap.c -o $(BUILD)/test_pcap_asan
	./$(BUILD)/test_hash_asan
	./$(BUILD)/test_pcap_asan

clean:
	rm -rf $(BUILD)

.PHONY: all test asan clean
