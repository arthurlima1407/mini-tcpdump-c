/*
Tabela hash do projeto (M0).
As chaves sao sequencias de bytes com tamanho explicito, nao strings:
um IPv4 sao 4 bytes como chegam no pacote, um MAC sao 6 bytes (podem ter 0x00 no meio).
O valor e um contador de 64 bits (pacotes ou bytes, no M2).
*/
#ifndef HASH_H
#define HASH_H

#include <stddef.h>
#include <stdint.h>

// capacidade padrao. e primo: com potencia de 2 o FNV-1a ignora os bits altos de cada byte
#define HT_DEFAULT_CAPACITY 101

typedef struct HashEntry {
    uint8_t *key;            // copia propria da chave
    size_t key_len;
    uint64_t value;
    struct HashEntry *next;  // proximo no do mesmo bucket, ou NULL
} HashEntry;

typedef struct {
    HashEntry **buckets;     // vetor de ponteiros: cada posicao e o inicio de uma lista
    size_t capacity;
    size_t count;
} HashTable;

/*
ponteiro para funcao usado pelo ht_foreach.
user e repassado sem ser olhado: e por ele que a funcao de visita acessa os dados de quem chamou.
*/
typedef void (*HtVisitFn)(const uint8_t *key, size_t key_len,
                          uint64_t value, void *user);

// hash FNV-1a de 64 bits dos len bytes em data. data so pode ser NULL se len for 0
uint64_t ht_hash_bytes(const void *data, size_t len);

// capacity 0 usa HT_DEFAULT_CAPACITY. devolve NULL se faltar memoria. liberar com ht_free
HashTable *ht_create(size_t capacity);

/*
insere a chave com o valor; se ja existe, so atualiza o valor.
a tabela guarda uma copia dos bytes, entao o buffer de quem chamou pode ser reutilizado.
devolve 0, ou -1 em erro (ht ou key NULL, key_len 0, falta de memoria).
*/
int ht_insert(HashTable *ht, const void *key, size_t key_len, uint64_t value);

/*
soma delta ao valor da chave, ou cria a chave valendo delta. faz uma busca so.
e o contador do M2: ht_add(..., 1) conta um pacote, ht_add(..., tamanho) conta bytes.
devolve 0, ou -1 em erro (mesmas regras do ht_insert).
*/
int ht_add(HashTable *ht, const void *key, size_t key_len, uint64_t delta);

// quantas chaves a tabela guarda (0 se ht for NULL)
size_t ht_count(const HashTable *ht);

// se achar, escreve o valor em *out e devolve 1. senao devolve 0 e nao mexe em *out
int ht_get(const HashTable *ht, const void *key, size_t key_len, uint64_t *out);

/*
chama fn(key, key_len, value, user) uma vez para cada chave, sem ordem util.
a funcao de visita nao pode inserir nem remover chaves durante o percurso,
e nao deve guardar o ponteiro da chave: os bytes pertencem a tabela.
*/
void ht_foreach(const HashTable *ht, HtVisitFn fn, void *user);

// libera tudo. aceita NULL. depois da chamada, ht nao pode mais ser usado
void ht_free(HashTable *ht);

#endif
