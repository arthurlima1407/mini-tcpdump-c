/*
 * test_hash.c - Testes unitários da tabela hash (M0).
 *
 * Parte 1: testes da função de hash sobre bytes.
 *
 * Sem framework: a macro CHECK conta as falhas e mostra a linha que falhou.
 * O main retorna 1 se algo falhou, e aí o 'make test' termina com erro.
 */

#include "hash.h"

#include <stdio.h>
#include <string.h>

static int checks = 0;
static int failures = 0;

/* __FILE__ e __LINE__: o pré-processador troca pelo arquivo e pela linha.
 * #cond: transforma a expressão em texto, para mostrar o que falhou.
 * do { ... } while (0): faz a macro se comportar como um único comando. */
#define CHECK(cond)                                                    \
    do {                                                               \
        checks++;                                                      \
        if (!(cond)) {                                                 \
            failures++;                                                \
            printf("  FALHOU %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                              \
    } while (0)

/* Resultados oficiais do FNV-1a 64 bits: se batem, o algoritmo está certo.
 * Para texto, o tamanho é strlen(), ou seja, SEM o '\0' final. */
static void test_known_values(void)
{
    printf("test_known_values\n");
    CHECK(ht_hash_bytes("", 0) == 0xcbf29ce484222325ULL);  /* = offset basis */
    CHECK(ht_hash_bytes(NULL, 0) == 0xcbf29ce484222325ULL); /* len 0: nada é lido */
    CHECK(ht_hash_bytes("a", 1) == 0xaf63dc4c8601ec8cULL);
    CHECK(ht_hash_bytes("foobar", strlen("foobar")) == 0x85944171f73967e8ULL);
}

/* A mesma entrada precisa gerar sempre o mesmo hash. */
static void test_deterministic(void)
{
    printf("test_deterministic\n");
    uint8_t ip1[4] = {10, 0, 0, 1};
    uint8_t ip2[4] = {10, 0, 0, 1};   /* outro buffer, mesmos bytes */
    CHECK(ht_hash_bytes(ip1, 4) == ht_hash_bytes(ip2, 4));
}

/* Chaves parecidas (como IPs vizinhos) devem gerar hashes diferentes. */
static void test_similar_keys_differ(void)
{
    printf("test_similar_keys_differ\n");
    uint8_t a[4] = {10, 0, 0, 1};
    uint8_t b[4] = {10, 0, 0, 2};
    uint8_t c[4] = {1, 0, 0, 10};     /* mesmos bytes, outra ordem */
    CHECK(ht_hash_bytes(a, 4) != ht_hash_bytes(b, 4));
    CHECK(ht_hash_bytes(a, 4) != ht_hash_bytes(c, 4));
}

/*
 * O problema que a versão com string tinha: um MAC pode ter 0x00 no meio.
 * Uma função que para no '\0' veria estes dois MACs como "" (vazio) e daria
 * o MESMO hash para os dois. Com tamanho explícito, todos os 6 bytes contam.
 */
static void test_zero_bytes_count(void)
{
    printf("test_zero_bytes_count\n");
    uint8_t mac1[6] = {0x00, 0x1a, 0x2b, 0x00, 0x00, 0x01};
    uint8_t mac2[6] = {0x00, 0x1a, 0x2b, 0x00, 0x00, 0x02};
    uint8_t zero[1] = {0x00};

    CHECK(ht_hash_bytes(mac1, 6) != ht_hash_bytes(mac2, 6));
    CHECK(ht_hash_bytes(zero, 1) != ht_hash_bytes(zero, 0)); /* 1 byte 0x00 != nada */
}

/*
 * Fraqueza do FNV-1a com tamanho potência de 2.
 *
 * Em "hash % 16" só os 4 bits mais baixos do hash importam. Na multiplicação,
 * os bits baixos do resultado só dependem dos bits baixos dos fatores, então
 * os 4 bits altos de cada byte da chave NUNCA influenciam "hash % 16".
 *
 * Estes 16 IPs só diferem nos 4 bits altos do último byte
 * (10.0.0.1, 10.0.0.17, 10.0.0.33, ...): todos caem no MESMO bucket com % 16.
 * Com % 101 (primo), todos os bits do hash contam e eles se espalham.
 *
 * Conclusão para a Parte 4: a capacidade da tabela vai ser um número primo.
 */
static void test_power_of_two_weakness(void)
{
    printf("test_power_of_two_weakness\n");
    int used16[16] = {0};
    int used101[101] = {0};
    int distinct16 = 0, distinct101 = 0;

    for (int k = 0; k < 16; k++) {
        uint8_t ip[4] = {10, 0, 0, (uint8_t)((k << 4) | 1)};  /* 0x01, 0x11, ... 0xF1 */
        uint64_t h = ht_hash_bytes(ip, 4);

        if (!used16[h % 16])   { used16[h % 16] = 1;   distinct16++; }
        if (!used101[h % 101]) { used101[h % 101] = 1; distinct101++; }
    }
    printf("  16 IPs -> %d bucket(s) com %% 16, %d buckets com %% 101\n",
           distinct16, distinct101);

    CHECK(distinct16 == 1);     /* documenta a fraqueza: todos colidem */
    CHECK(distinct101 >= 12);   /* com primo, quase todos separados */
}

/*
 * Distribuição: gera KEYS chaves binárias e conta quantas caem em cada
 * bucket com "hash % nbuckets". Uma boa função enche os buckets por igual.
 *   use_mac = 0 -> chaves de 4 bytes (IPs 10.0.x.y sequenciais)
 *   use_mac = 1 -> chaves de 6 bytes (MACs com 0x00 no meio)
 */
enum { KEYS = 10000, MAX_BUCKETS = 101 };

static void check_distribution(int nbuckets, int use_mac)
{
    int counts[MAX_BUCKETS] = {0};

    for (int i = 0; i < KEYS; i++) {
        uint8_t key[6];
        size_t len;
        uint8_t hi = (uint8_t)(i >> 8);    /* byte alto do contador */
        uint8_t lo = (uint8_t)(i & 0xFF);  /* byte baixo do contador */

        if (use_mac) {
            uint8_t mac[6] = {0x00, 0x1a, 0x2b, 0x00, hi, lo};
            memcpy(key, mac, 6);
            len = 6;
        } else {
            uint8_t ip[4] = {10, 0, hi, lo};
            memcpy(key, ip, 4);
            len = 4;
        }
        counts[ht_hash_bytes(key, len) % (uint64_t)nbuckets]++;
    }

    int min = KEYS, max = 0;
    for (int b = 0; b < nbuckets; b++) {
        if (counts[b] < min) min = counts[b];
        if (counts[b] > max) max = counts[b];
    }
    int avg = KEYS / nbuckets;
    printf("  %-4s %% %3d: media %4d, min %4d, max %4d\n",
           use_mac ? "MAC" : "IP", nbuckets, avg, min, max);

    /* Tolerância: nenhum bucket com menos da metade ou mais de 1,5x a média. */
    CHECK(min > avg / 2);
    CHECK(max < avg + avg / 2);
}

static void test_distribution(void)
{
    printf("test_distribution\n");
    check_distribution(16, 0);
    check_distribution(101, 0);
    check_distribution(16, 1);
    check_distribution(101, 1);
}

int main(void)
{
    test_known_values();
    test_deterministic();
    test_similar_keys_differ();
    test_zero_bytes_count();
    test_power_of_two_weakness();
    test_distribution();

    printf("\n%d checks, %d falhas\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
