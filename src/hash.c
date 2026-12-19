/*
Tabela hash com chaves em bytes e valores uint64_t (M0).
Colisoes tratadas por encadeamento separado: cada bucket e uma lista ligada.
No projeto, a chave e um IP, um MAC ou uma conversa e o valor e um contador.
*/

#include "hash.h"

#include <stdlib.h>
#include <string.h>

#define FNV_OFFSET_BASIS 14695981039346656037ULL
#define FNV_PRIME        1099511628211ULL

/*
FNV-1a de 64 bits: para cada byte, hash = (hash XOR byte) * FNV_PRIME.
o laco e controlado por len e nao por '\0', entao funciona com dados binarios.
o estouro da multiplicacao em uint64_t "da a volta" (modulo 2^64), o que e definido pelo padrao.
*/
uint64_t ht_hash_bytes(const void *data, size_t len)
{
    uint64_t hash = FNV_OFFSET_BASIS;
    const unsigned char *p = data;   // unsigned char: bytes de 0 a 255, nunca negativos

    for (size_t i = 0; i < len; i++) {
        hash ^= (uint64_t)p[i];
        hash *= FNV_PRIME;
    }
    return hash;
}

// em qual bucket a chave deve ficar
static size_t bucket_index(const HashTable *ht, const void *key, size_t key_len)
{
    return (size_t)(ht_hash_bytes(key, key_len) % ht->capacity);
}

/*
procura a chave na lista do bucket idx. devolve o no, ou NULL se nao achar.
recebe o indice ja calculado para que ht_insert, ht_add e ht_get calculem o hash uma vez so.
o tamanho e comparado antes do memcmp: com tamanhos diferentes, o memcmp leria alem do fim da chave menor.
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
cria um no com copia propria da chave e coloca no inicio da lista do bucket idx.
devolve 0, ou -1 se faltar memoria (a tabela fica como estava).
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
        free(node);   // desfaz o malloc do no
        return -1;
    }
    memcpy(node->key, key, key_len);
    node->key_len = key_len;
    node->value = value;

    node->next = ht->buckets[idx];
    ht->buckets[idx] = node;
    ht->count++;
    return 0;
}

/*
calloc zera o vetor: todos os buckets comecam NULL (listas vazias).
alem disso, o calloc verifica se capacity * tamanho estoura, o que o malloc(capacity * tamanho) nao faz.
*/
HashTable *ht_create(size_t capacity)
{
    if (capacity == 0) {
        capacity = HT_DEFAULT_CAPACITY;   // evita % 0
    }

    HashTable *ht = malloc(sizeof(HashTable));
    if (ht == NULL) {
        return NULL;
    }

    ht->buckets = calloc(capacity, sizeof(HashEntry *));
    if (ht->buckets == NULL) {
        free(ht);
        return NULL;
    }

    ht->capacity = capacity;
    ht->count = 0;
    return ht;
}

// se a chave ja existe, so troca o valor; senao cria o no
int ht_insert(HashTable *ht, const void *key, size_t key_len, uint64_t value)
{
    if (ht == NULL || key == NULL || key_len == 0) {
        return -1;
    }

    size_t idx = bucket_index(ht, key, key_len);
    HashEntry *existing = find_entry(ht, idx, key, key_len);
    if (existing != NULL) {
        existing->value = value;
        return 0;
    }
    return add_new_entry(ht, idx, key, key_len, value);
}

// igual ao ht_insert, mas soma delta em vez de sobrescrever
int ht_add(HashTable *ht, const void *key, size_t key_len, uint64_t delta)
{
    if (ht == NULL || key == NULL || key_len == 0) {
        return -1;
    }

    size_t idx = bucket_index(ht, key, key_len);
    HashEntry *existing = find_entry(ht, idx, key, key_len);
    if (existing != NULL) {
        existing->value += delta;
        return 0;
    }
    return add_new_entry(ht, idx, key, key_len, delta);
}

size_t ht_count(const HashTable *ht)
{
    return ht == NULL ? 0 : ht->count;
}

// o valor sai pelo ponteiro out; o retorno so diz se achou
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
            fn(e->key, e->key_len, e->value, user);
        }
    }
}

/*
libera de dentro para fora: chave, no, vetor e a propria struct.
o next e guardado antes do free(e): depois do free, ler e->next seria use-after-free.
*/
void ht_free(HashTable *ht)
{
    if (ht == NULL) {
        return;
    }

    for (size_t i = 0; i < ht->capacity; i++) {
        HashEntry *e = ht->buckets[i];
        while (e != NULL) {
            HashEntry *next = e->next;
            free(e->key);
            free(e);
            e = next;
        }
    }
    free(ht->buckets);
    free(ht);
}
