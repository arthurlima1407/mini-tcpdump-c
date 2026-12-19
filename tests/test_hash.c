/*
Testes da tabela hash (M0).
Parte 1: funcao de hash. Parte 2: criar, inserir, buscar e liberar.
Parte 3: ht_add, ht_count e ht_foreach. Parte 4: stress test contra um modelo simples.
*/

#include "hash.h"
#include "check.h"

#include <stdio.h>
#include <string.h>

/* ---------------- Parte 1: funcao de hash ---------------- */

// valores oficiais do FNV-1a 64 bits. para texto, o tamanho e o strlen (sem o '\0')
static void test_known_values(void)
{
    printf("test_known_values\n");
    CHECK(ht_hash_bytes("", 0) == 0xcbf29ce484222325ULL);
    CHECK(ht_hash_bytes(NULL, 0) == 0xcbf29ce484222325ULL);
    CHECK(ht_hash_bytes("a", 1) == 0xaf63dc4c8601ec8cULL);
    CHECK(ht_hash_bytes("foobar", strlen("foobar")) == 0x85944171f73967e8ULL);
}

static void test_deterministic(void)
{
    printf("test_deterministic\n");
    uint8_t ip1[4] = {10, 0, 0, 1};
    uint8_t ip2[4] = {10, 0, 0, 1};
    CHECK(ht_hash_bytes(ip1, 4) == ht_hash_bytes(ip2, 4));
}

static void test_similar_keys_differ(void)
{
    printf("test_similar_keys_differ\n");
    uint8_t a[4] = {10, 0, 0, 1};
    uint8_t b[4] = {10, 0, 0, 2};
    uint8_t c[4] = {1, 0, 0, 10};   // mesmos bytes, outra ordem
    CHECK(ht_hash_bytes(a, 4) != ht_hash_bytes(b, 4));
    CHECK(ht_hash_bytes(a, 4) != ht_hash_bytes(c, 4));
}

// uma funcao que parasse no '\0' veria esses dois MACs como vazios e daria o mesmo hash
static void test_zero_bytes_count(void)
{
    printf("test_zero_bytes_count\n");
    uint8_t mac1[6] = {0x00, 0x1a, 0x2b, 0x00, 0x00, 0x01};
    uint8_t mac2[6] = {0x00, 0x1a, 0x2b, 0x00, 0x00, 0x02};
    uint8_t zero[1] = {0x00};

    CHECK(ht_hash_bytes(mac1, 6) != ht_hash_bytes(mac2, 6));
    CHECK(ht_hash_bytes(zero, 1) != ht_hash_bytes(zero, 0));
}

/*
com "hash % 16" so os 4 bits baixos do hash importam, e na multiplicacao os bits baixos
do resultado so dependem dos bits baixos dos fatores. entao os 4 bits altos de cada byte
nunca influenciam o bucket. estes 16 IPs (10.0.0.1, .17, .33, ...) caem todos no mesmo.
*/
static void test_power_of_two_weakness(void)
{
    printf("test_power_of_two_weakness\n");
    int used16[16] = {0};
    int used101[101] = {0};
    int distinct16 = 0, distinct101 = 0;

    for (int k = 0; k < 16; k++) {
        uint8_t ip[4] = {10, 0, 0, (uint8_t)((k << 4) | 1)};
        uint64_t h = ht_hash_bytes(ip, 4);

        if (!used16[h % 16])   { used16[h % 16] = 1;   distinct16++; }
        if (!used101[h % 101]) { used101[h % 101] = 1; distinct101++; }
    }
    printf("  16 IPs -> %d bucket(s) com %% 16, %d buckets com %% 101\n",
           distinct16, distinct101);

    CHECK(distinct16 == 1);
    CHECK(distinct101 >= 12);
}

/*
distribuicao de 10000 chaves em 3 padroes.
so o % 101 e verificado: o % 16 sai "perfeito" com chaves sequenciais, mas isso mede
o padrao das chaves e nao o hash. o padrao IP_BITS_ALTOS mostra o outro lado.
*/
enum { KEYS = 10000, MAX_BUCKETS = 101 };

enum KeyPattern {
    IP_SEQUENCIAL,   // 10.0.0.0, 10.0.0.1, ...
    IP_BITS_ALTOS,   // so os 4 bits altos de cada byte variam
    MAC_COM_ZEROS    // 00:1a:2b:00:xx:yy
};

// monta a i-esima chave do padrao em key e devolve o tamanho dela
static size_t make_key(enum KeyPattern pattern, int i, uint8_t key[6])
{
    switch (pattern) {
    case IP_SEQUENCIAL:
        key[0] = 10;
        key[1] = 0;
        key[2] = (uint8_t)(i >> 8);
        key[3] = (uint8_t)(i & 0xFF);
        return 4;
    case IP_BITS_ALTOS:   // ex.: i = 0x1234 -> 0x1A.0x20.0x30.0x41
        key[0] = (uint8_t)((((i >> 12) & 0xF) << 4) | 0xA);
        key[1] = (uint8_t)(((i >> 8) & 0xF) << 4);
        key[2] = (uint8_t)(((i >> 4) & 0xF) << 4);
        key[3] = (uint8_t)(((i & 0xF) << 4) | 1);
        return 4;
    case MAC_COM_ZEROS:
    default:
        key[0] = 0x00;
        key[1] = 0x1a;
        key[2] = 0x2b;
        key[3] = 0x00;
        key[4] = (uint8_t)(i >> 8);
        key[5] = (uint8_t)(i & 0xFF);
        return 6;
    }
}

static void distribute(enum KeyPattern pattern, int nbuckets, int *min, int *max)
{
    int counts[MAX_BUCKETS] = {0};
    uint8_t key[6];

    for (int i = 0; i < KEYS; i++) {
        size_t len = make_key(pattern, i, key);
        counts[ht_hash_bytes(key, len) % (uint64_t)nbuckets]++;
    }

    *min = KEYS;
    *max = 0;
    for (int b = 0; b < nbuckets; b++) {
        if (counts[b] < *min) *min = counts[b];
        if (counts[b] > *max) *max = counts[b];
    }
}

static void check_pattern(enum KeyPattern pattern, const char *name)
{
    int min, max;

    distribute(pattern, 16, &min, &max);
    printf("  %-14s %% 16 : media %4d, min %4d, max %4d  (so informativo)\n",
           name, KEYS / 16, min, max);

    distribute(pattern, 101, &min, &max);
    int avg = KEYS / 101;
    printf("  %-14s %% 101: media %4d, min %4d, max %4d\n", name, avg, min, max);

    // nenhum bucket com menos da metade ou mais de 1,5x a media
    CHECK(min > avg / 2);
    CHECK(max < avg + avg / 2);
}

static void test_distribution(void)
{
    printf("test_distribution\n");
    check_pattern(IP_SEQUENCIAL, "IP sequencial");
    check_pattern(IP_BITS_ALTOS, "IP bits altos");
    check_pattern(MAC_COM_ZEROS, "MAC com zeros");
}

/* ---------------- Parte 2: criar, inserir, buscar e liberar ---------------- */

// teste "caixa branca": olha dentro da struct para contar os nos de um bucket
static size_t bucket_length(const HashTable *ht, size_t idx)
{
    size_t n = 0;
    for (HashEntry *e = ht->buckets[idx]; e != NULL; e = e->next) {
        n++;
    }
    return n;
}

static void test_create_and_free(void)
{
    printf("test_create_and_free\n");
    HashTable *ht = ht_create(7);
    CHECK(ht != NULL);
    CHECK(ht->capacity == 7);
    CHECK(ht_count(ht) == 0);
    CHECK(ht->buckets[0] == NULL && ht->buckets[6] == NULL);   // calloc zerou
    ht_free(ht);

    ht = ht_create(0);
    CHECK(ht != NULL);
    CHECK(ht->capacity == HT_DEFAULT_CAPACITY);
    ht_free(ht);

    ht_free(NULL);
}

static void test_insert_and_get(void)
{
    printf("test_insert_and_get\n");
    HashTable *ht = ht_create(0);
    uint8_t ip_a[4] = {192, 168, 0, 1};
    uint8_t ip_b[4] = {10, 0, 0, 1};
    uint64_t v = 0;

    CHECK(ht_insert(ht, ip_a, 4, 10) == 0);
    CHECK(ht_insert(ht, ip_b, 4, 20) == 0);
    CHECK(ht_count(ht) == 2);

    CHECK(ht_get(ht, ip_a, 4, &v) == 1 && v == 10);
    CHECK(ht_get(ht, ip_b, 4, &v) == 1 && v == 20);

    ht_free(ht);
}

static void test_missing_key(void)
{
    printf("test_missing_key\n");
    HashTable *ht = ht_create(0);
    uint8_t ip_a[4] = {10, 0, 0, 1};
    uint8_t ip_b[4] = {10, 0, 0, 2};
    uint64_t v = 12345;

    CHECK(ht_get(ht, ip_a, 4, &v) == 0);
    ht_insert(ht, ip_a, 4, 1);
    CHECK(ht_get(ht, ip_b, 4, &v) == 0);
    CHECK(v == 12345);   // *out nao foi alterado

    ht_free(ht);
}

static void test_update_existing(void)
{
    printf("test_update_existing\n");
    HashTable *ht = ht_create(0);
    uint8_t mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    uint64_t v = 0;

    ht_insert(ht, mac, 6, 1);
    ht_insert(ht, mac, 6, 99);
    CHECK(ht_count(ht) == 1);
    CHECK(ht_get(ht, mac, 6, &v) == 1 && v == 99);

    ht_free(ht);
}

// o parser reutiliza o mesmo buffer a cada pacote: a tabela precisa ter a sua copia
static void test_key_is_copied(void)
{
    printf("test_key_is_copied\n");
    HashTable *ht = ht_create(0);
    uint8_t buf[4] = {8, 8, 8, 8};
    uint8_t google[4] = {8, 8, 8, 8};
    uint64_t v = 0;

    ht_insert(ht, buf, 4, 53);
    memset(buf, 0xFF, sizeof(buf));

    CHECK(ht_get(ht, google, 4, &v) == 1 && v == 53);
    CHECK(ht_get(ht, buf, 4, &v) == 0);

    ht_free(ht);
}

// com 1 bucket so, toda chave colide e vai para a mesma lista
static void test_collisions(void)
{
    printf("test_collisions\n");
    HashTable *ht = ht_create(1);
    uint8_t k[4][4] = {
        {10, 0, 0, 1}, {10, 0, 0, 2}, {10, 0, 0, 3}, {10, 0, 0, 4}
    };
    uint8_t absent[4] = {10, 0, 0, 5};
    uint64_t v = 0;

    for (int i = 0; i < 4; i++) {
        ht_insert(ht, k[i], 4, (uint64_t)(i + 1));
    }

    CHECK(ht_count(ht) == 4);
    CHECK(bucket_length(ht, 0) == 4);
    for (int i = 0; i < 4; i++) {
        CHECK(ht_get(ht, k[i], 4, &v) == 1 && v == (uint64_t)(i + 1));
    }
    CHECK(ht_get(ht, absent, 4, &v) == 0);

    ht_free(ht);
}

// chaves iguais = mesmo tamanho e mesmos bytes. 1 bucket forca a comparacao
static void test_binary_keys_and_lengths(void)
{
    printf("test_binary_keys_and_lengths\n");
    HashTable *ht = ht_create(1);
    uint8_t mac1[6] = {0x00, 0x1a, 0x2b, 0x00, 0x00, 0x01};
    uint8_t mac2[6] = {0x00, 0x1a, 0x2b, 0x00, 0x00, 0x02};
    uint8_t six[6]  = {10, 0, 0, 1, 0, 0};
    uint64_t v = 0;

    ht_insert(ht, mac1, 6, 1);
    ht_insert(ht, mac2, 6, 2);
    CHECK(ht_count(ht) == 2);

    ht_insert(ht, six, 4, 40);   // 10.0.0.1
    ht_insert(ht, six, 6, 60);   // mesmos 4 primeiros bytes, tamanho diferente
    CHECK(ht_count(ht) == 4);
    CHECK(ht_get(ht, six, 4, &v) == 1 && v == 40);
    CHECK(ht_get(ht, six, 6, &v) == 1 && v == 60);
    CHECK(ht_get(ht, six, 3, &v) == 0);

    ht_free(ht);
}

static void test_large_value(void)
{
    printf("test_large_value\n");
    HashTable *ht = ht_create(0);
    uint8_t ip[4] = {1, 1, 1, 1};
    uint64_t v = 0;

    ht_insert(ht, ip, 4, UINT64_MAX);
    CHECK(ht_get(ht, ip, 4, &v) == 1 && v == UINT64_MAX);

    ht_free(ht);
}

static void test_many_keys(void)
{
    printf("test_many_keys\n");
    HashTable *ht = ht_create(0);
    uint64_t v = 0;
    int ok = 1;

    for (int i = 0; i < 1000; i++) {
        uint8_t ip[4] = {10, 0, (uint8_t)(i >> 8), (uint8_t)(i & 0xFF)};
        if (ht_insert(ht, ip, 4, (uint64_t)i) != 0) {
            ok = 0;
        }
    }
    CHECK(ok);
    CHECK(ht_count(ht) == 1000);

    for (int i = 0; i < 1000; i++) {
        uint8_t ip[4] = {10, 0, (uint8_t)(i >> 8), (uint8_t)(i & 0xFF)};
        if (ht_get(ht, ip, 4, &v) != 1 || v != (uint64_t)i) {
            ok = 0;
        }
    }
    CHECK(ok);

    // a soma do tamanho das listas tem que bater com a contagem
    size_t total = 0;
    for (size_t b = 0; b < ht->capacity; b++) {
        total += bucket_length(ht, b);
    }
    CHECK(total == ht_count(ht));

    ht_free(ht);
}

static void test_invalid_args(void)
{
    printf("test_invalid_args\n");
    HashTable *ht = ht_create(0);
    uint8_t ip[4] = {10, 0, 0, 1};
    uint64_t v = 7;

    CHECK(ht_insert(NULL, ip, 4, 1) == -1);
    CHECK(ht_insert(ht, NULL, 4, 1) == -1);
    CHECK(ht_insert(ht, ip, 0, 1) == -1);
    CHECK(ht_count(ht) == 0);

    CHECK(ht_get(NULL, ip, 4, &v) == 0);
    CHECK(ht_get(ht, NULL, 4, &v) == 0);
    CHECK(ht_get(ht, ip, 0, &v) == 0);
    CHECK(ht_get(ht, ip, 4, NULL) == 0);
    CHECK(v == 7);

    ht_free(ht);
}

/* ---------------- Parte 3: ht_add, ht_count e ht_foreach ---------------- */

static void test_add_creates_and_accumulates(void)
{
    printf("test_add_creates_and_accumulates\n");
    HashTable *ht = ht_create(0);
    uint8_t ip_a[4] = {10, 0, 0, 1};
    uint8_t ip_b[4] = {10, 0, 0, 2};
    uint64_t v = 0;

    CHECK(ht_add(ht, ip_a, 4, 1) == 0);
    CHECK(ht_add(ht, ip_a, 4, 1) == 0);
    CHECK(ht_add(ht, ip_a, 4, 1) == 0);
    CHECK(ht_get(ht, ip_a, 4, &v) == 1 && v == 3);
    CHECK(ht_count(ht) == 1);

    CHECK(ht_add(ht, ip_b, 4, 1500) == 0);
    CHECK(ht_get(ht, ip_b, 4, &v) == 1 && v == 1500);
    CHECK(ht_count(ht) == 2);

    ht_free(ht);
}

static void test_add_after_insert(void)
{
    printf("test_add_after_insert\n");
    HashTable *ht = ht_create(0);
    uint8_t mac[6] = {0x00, 0x1a, 0x2b, 0x00, 0x00, 0x01};
    uint64_t v = 0;

    ht_insert(ht, mac, 6, 10);
    ht_add(ht, mac, 6, 5);
    CHECK(ht_get(ht, mac, 6, &v) == 1 && v == 15);
    ht_insert(ht, mac, 6, 0);   // insert sobrescreve
    CHECK(ht_get(ht, mac, 6, &v) == 1 && v == 0);
    CHECK(ht_count(ht) == 1);

    ht_free(ht);
}

static void test_add_invalid_args(void)
{
    printf("test_add_invalid_args\n");
    HashTable *ht = ht_create(0);
    uint8_t ip[4] = {10, 0, 0, 1};

    CHECK(ht_add(NULL, ip, 4, 1) == -1);
    CHECK(ht_add(ht, NULL, 4, 1) == -1);
    CHECK(ht_add(ht, ip, 0, 1) == -1);
    CHECK(ht_count(ht) == 0);
    CHECK(ht_count(NULL) == 0);

    ht_free(ht);
}

// dados que a funcao de visita acumula; chegam pelo ponteiro user
typedef struct {
    size_t visits;
    uint64_t sum;
} Totals;

static void sum_values(const uint8_t *key, size_t key_len, uint64_t value, void *user)
{
    (void)key;   // nao usados: o (void) evita o warning
    (void)key_len;
    Totals *t = user;
    t->visits++;
    t->sum += value;
}

static void test_foreach(void)
{
    printf("test_foreach\n");
    HashTable *ht = ht_create(0);
    Totals t = {0, 0};

    ht_foreach(ht, sum_values, &t);
    CHECK(t.visits == 0);

    uint8_t k[3][4] = {{10, 0, 0, 1}, {10, 0, 0, 2}, {10, 0, 0, 3}};
    for (int i = 0; i < 3; i++) {
        ht_add(ht, k[i], 4, (uint64_t)(i + 1));
    }

    ht_foreach(ht, sum_values, &t);
    CHECK(t.visits == 3);
    CHECK(t.sum == 6);

    ht_foreach(NULL, sum_values, &t);
    ht_foreach(ht, NULL, &t);
    CHECK(t.visits == 3);

    ht_free(ht);
}

/* ---------------- Parte 4: stress test contra um modelo simples ---------------- */

/*
faz as mesmas operacoes na tabela e num vetor com busca linear (lento, mas simples demais
para errar) e compara tudo no final. se 100 mil ht_add aleatorios concordam, a tabela esta certa.
*/
enum {
    STRESS_OPS = 100000,
    KEY_POOL   = 1000,
    MODEL_MAX  = 2 * KEY_POOL   // cada valor do pool vira chave de 4 ou de 6 bytes
};

typedef struct {
    uint8_t key[6];
    size_t len;
    uint64_t value;
} ModelEntry;

typedef struct {
    ModelEntry entries[MODEL_MAX];
    size_t n;
} Model;

static Model model;   // ~48 KB: global para nao ocupar a pilha

/*
xorshift64: gerador pseudoaleatorio com semente fixa, sempre a mesma sequencia.
se o teste falhar, falha igual toda vez (o rand() muda de sistema para sistema).
*/
static uint64_t rng_state;

static uint64_t rng_next(void)
{
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

static ModelEntry *model_find(Model *m, const uint8_t *key, size_t len)
{
    for (size_t i = 0; i < m->n; i++) {
        if (m->entries[i].len == len && memcmp(m->entries[i].key, key, len) == 0) {
            return &m->entries[i];
        }
    }
    return NULL;
}

static int model_add(Model *m, const uint8_t *key, size_t len, uint64_t delta)
{
    ModelEntry *e = model_find(m, key, len);
    if (e != NULL) {
        e->value += delta;
        return 0;
    }
    if (m->n >= MODEL_MAX) {
        return -1;
    }
    e = &m->entries[m->n++];
    memcpy(e->key, key, len);
    e->len = len;
    e->value = delta;
    return 0;
}

typedef struct {
    Model *model;
    size_t visits;
    size_t mismatches;
} CompareCtx;

// chamada pelo ht_foreach: cada chave da tabela tem que existir no modelo com o mesmo valor
static void compare_with_model(const uint8_t *key, size_t key_len,
                               uint64_t value, void *user)
{
    CompareCtx *ctx = user;
    ModelEntry *e = model_find(ctx->model, key, key_len);
    ctx->visits++;
    if (e == NULL || e->value != value) {
        ctx->mismatches++;
    }
}

static void stress_with_capacity(size_t capacity)
{
    HashTable *ht = ht_create(capacity);
    int add_errors = 0;

    model.n = 0;
    rng_state = 0x2545F4914F6CDD1DULL;

    for (int op = 0; op < STRESS_OPS; op++) {
        uint64_t r = rng_next();
        unsigned x = (unsigned)(r % KEY_POOL);
        size_t len = ((r >> 32) & 1) ? 6 : 4;   // mesmo prefixo, tamanhos diferentes
        uint8_t key[6] = {10, 0, (uint8_t)(x >> 8), (uint8_t)(x & 0xFF), 0, 0};
        uint64_t delta = 60 + (r >> 40) % 1455;   // tamanho de um quadro Ethernet

        if (ht_add(ht, key, len, delta) != 0) {
            add_errors++;
        }
        if (model_add(&model, key, len, delta) != 0) {
            add_errors++;
        }
    }

    CHECK(add_errors == 0);
    CHECK(ht_count(ht) == model.n);

    // cada chave do modelo esta na tabela, com o mesmo valor
    size_t wrong = 0;
    for (size_t i = 0; i < model.n; i++) {
        uint64_t v = 0;
        if (ht_get(ht, model.entries[i].key, model.entries[i].len, &v) != 1
            || v != model.entries[i].value) {
            wrong++;
        }
    }
    CHECK(wrong == 0);

    // e o caminho inverso: cada chave da tabela esta no modelo
    CompareCtx ctx = {&model, 0, 0};
    ht_foreach(ht, compare_with_model, &ctx);
    CHECK(ctx.visits == model.n);
    CHECK(ctx.mismatches == 0);

    printf("  capacidade %3zu: %d adds, %zu chaves, %zu divergencias\n",
           capacity, STRESS_OPS, model.n, wrong + ctx.mismatches);
    ht_free(ht);
}

static void test_stress_against_model(void)
{
    printf("test_stress_against_model\n");
    stress_with_capacity(7);     // poucas gavetas: listas longas
    stress_with_capacity(101);
}

int main(void)
{
    printf("== Parte 1: funcao de hash ==\n");
    test_known_values();
    test_deterministic();
    test_similar_keys_differ();
    test_zero_bytes_count();
    test_power_of_two_weakness();
    test_distribution();

    printf("\n== Parte 2: criar, inserir, buscar, liberar ==\n");
    test_create_and_free();
    test_insert_and_get();
    test_missing_key();
    test_update_existing();
    test_key_is_copied();
    test_collisions();
    test_binary_keys_and_lengths();
    test_large_value();
    test_many_keys();
    test_invalid_args();

    printf("\n== Parte 3: ht_add, ht_count, ht_foreach ==\n");
    test_add_creates_and_accumulates();
    test_add_after_insert();
    test_add_invalid_args();
    test_foreach();

    printf("\n== Parte 4: stress test ==\n");
    test_stress_against_model();

    return check_summary();
}
