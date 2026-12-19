/*
 * hash.c - Implementação da tabela hash (M0).
 *
 * Parte 1: função de hash FNV-1a 64 bits sobre bytes.
 * Parte 2: criar, inserir, buscar e liberar.
 * Parte 3: ht_add (contador), ht_count e ht_foreach (percorrer).
 */

#include "hash.h"

#include <stdlib.h>   /* malloc, calloc, free */
#include <string.h>   /* memcmp, memcpy */

/* Constantes oficiais do FNV-1a de 64 bits. */
#define FNV_OFFSET_BASIS 14695981039346656037ULL
#define FNV_PRIME        1099511628211ULL

/* ------------------------------------------------------------------ */
/* Parte 1: função de hash                                             */
/* ------------------------------------------------------------------ */

/*
 * Algoritmo:
 *   hash = FNV_OFFSET_BASIS
 *   para cada um dos 'len' bytes:
 *       hash = hash XOR byte
 *       hash = hash * FNV_PRIME
 *
 * - O XOR coloca o byte nos 8 bits mais baixos do hash.
 * - A multiplicação espalha esses bits para os 64 bits.
 * - uint64_t é sem sinal: se a multiplicação passar de 2^64, o resultado
 *   "dá a volta" (módulo 2^64). Isso é definido pelo padrão C, não é UB.
 *
 * O laço é controlado por 'len', e não por um '\0'. Por isso a função
 * funciona com dados binários (IP em 4 bytes, MAC com 0x00 no meio).
 */
uint64_t ht_hash_bytes(const void *data, size_t len)
{
    uint64_t hash = FNV_OFFSET_BASIS;

    /* void * não pode ser lido diretamente: convertemos para "ponteiro para
     * bytes". unsigned char garante valores de 0 a 255 (nunca negativos). */
    const unsigned char *p = (const unsigned char *)data;

    for (size_t i = 0; i < len; i++) {
        hash ^= (uint64_t)p[i];
        hash *= FNV_PRIME;
    }
    return hash;
}

/* ------------------------------------------------------------------ */
/* Funções auxiliares (static = visíveis só dentro deste arquivo)       */
/* ------------------------------------------------------------------ */

/* Converte o hash (número de 64 bits) em um índice válido do vetor. */
static size_t bucket_index(const HashTable *ht, const void *key, size_t key_len)
{
    return (size_t)(ht_hash_bytes(key, key_len) % ht->capacity);
}

/*
 * Procura a chave na lista do bucket 'idx'.
 * Retorna o nó, ou NULL se a chave não existe.
 *
 * Recebe o índice já calculado: quem chama (ht_insert, ht_add) precisa do
 * mesmo índice para inserir o nó novo, e assim o hash é calculado UMA vez.
 *
 * Duas chaves são iguais quando têm o MESMO tamanho E os mesmos bytes.
 * O teste do tamanho vem primeiro por dois motivos:
 *   1) é barato e descarta a maioria dos casos;
 *   2) memcmp lê key_len bytes dos DOIS lados. Se o nó tivesse uma chave
 *      menor, memcmp leria além do fim dela (acesso fora do buffer).
 *
 * Usada por ht_insert e ht_get, para não repetir o mesmo laço duas vezes.
 */
static HashEntry *find_entry(const HashTable *ht, size_t idx,
                             const void *key, size_t key_len)
{
    for (HashEntry *e = ht->buckets[idx]; e != NULL; e = e->next) {
        if (e->key_len == key_len && memcmp(e->key, key, key_len) == 0) {
            return e;
        }
    }
    return NULL;
}

/*
 * Cria um nó novo (com cópia própria da chave) e o coloca no INÍCIO da
 * lista do bucket 'idx'. Retorna 0, ou -1 se faltar memória (nesse caso
 * a tabela fica exatamente como estava).
 * Usada por ht_insert e ht_add.
 */
static int add_new_entry(HashTable *ht, size_t idx,
                         const void *key, size_t key_len, uint64_t value)
{
    HashEntry *node = malloc(sizeof(HashEntry));
    if (node == NULL) {
        return -1;
    }

    node->key = malloc(key_len);
    if (node->key == NULL) {
        free(node);   /* desfaz o malloc do nó */
        return -1;
    }
    memcpy(node->key, key, key_len);
    node->key_len = key_len;
    node->value = value;

    node->next = ht->buckets[idx];   /* o novo aponta para a antiga cabeça */
    ht->buckets[idx] = node;         /* e passa a ser a cabeça */
    ht->count++;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Parte 2: criar, inserir, buscar e liberar                           */
/* ------------------------------------------------------------------ */

HashTable *ht_create(size_t capacity)
{
    if (capacity == 0) {
        capacity = HT_DEFAULT_CAPACITY;   /* evita divisão por zero no % */
    }

    HashTable *ht = malloc(sizeof(HashTable));
    if (ht == NULL) {
        return NULL;
    }

    /* calloc(qtd, tamanho) reserva qtd * tamanho bytes ZERADOS.
     * Todos os ponteiros começam como NULL, ou seja, todas as listas vazias.
     * Vantagem sobre malloc(qtd * tamanho): o calloc verifica se a
     * multiplicação estoura e, nesse caso, retorna NULL. */
    ht->buckets = calloc(capacity, sizeof(HashEntry *));
    if (ht->buckets == NULL) {
        free(ht);   /* desfaz o primeiro malloc antes de desistir */
        return NULL;
    }

    ht->capacity = capacity;
    ht->count = 0;
    return ht;
}

int ht_insert(HashTable *ht, const void *key, size_t key_len, uint64_t value)
{
    if (ht == NULL || key == NULL || key_len == 0) {
        return -1;
    }

    size_t idx = bucket_index(ht, key, key_len);   /* hash calculado 1 vez */

    /* A chave já existe? Só atualiza o valor. */
    HashEntry *existing = find_entry(ht, idx, key, key_len);
    if (existing != NULL) {
        existing->value = value;
        return 0;
    }

    /* Não existe: cria o nó no mesmo bucket. */
    return add_new_entry(ht, idx, key, key_len, value);
}

int ht_add(HashTable *ht, const void *key, size_t key_len, uint64_t delta)
{
    if (ht == NULL || key == NULL || key_len == 0) {
        return -1;
    }

    size_t idx = bucket_index(ht, key, key_len);   /* hash calculado 1 vez */

    HashEntry *existing = find_entry(ht, idx, key, key_len);
    if (existing != NULL) {
        /* uint64_t sem sinal: um estouro "daria a volta" (definido, não UB).
         * Na prática, 2^64 pacotes ou bytes nunca acontece. */
        existing->value += delta;
        return 0;
    }
    return add_new_entry(ht, idx, key, key_len, delta);
}

size_t ht_count(const HashTable *ht)
{
    return ht == NULL ? 0 : ht->count;
}

int ht_get(const HashTable *ht, const void *key, size_t key_len, uint64_t *out)
{
    if (ht == NULL || key == NULL || key_len == 0 || out == NULL) {
        return 0;
    }

    size_t idx = bucket_index(ht, key, key_len);
    HashEntry *e = find_entry(ht, idx, key, key_len);
    if (e == NULL) {
        return 0;
    }
    *out = e->value;
    return 1;
}

void ht_foreach(const HashTable *ht, HtVisitFn fn, void *user)
{
    if (ht == NULL || fn == NULL) {
        return;
    }

    for (size_t i = 0; i < ht->capacity; i++) {
        for (const HashEntry *e = ht->buckets[i]; e != NULL; e = e->next) {
            fn(e->key, e->key_len, e->value, user);   /* chama pelo ponteiro */
        }
    }
}

void ht_free(HashTable *ht)
{
    if (ht == NULL) {
        return;
    }

    /* Libera de dentro para fora: chave -> nó -> vetor -> struct. */
    for (size_t i = 0; i < ht->capacity; i++) {
        HashEntry *e = ht->buckets[i];
        while (e != NULL) {
            HashEntry *next = e->next;   /* guarda ANTES: depois do free(e),
                                            ler e->next seria use-after-free */
            free(e->key);
            free(e);
            e = next;
        }
    }
    free(ht->buckets);
    free(ht);
}
