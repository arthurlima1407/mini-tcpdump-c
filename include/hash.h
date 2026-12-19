#ifndef HASH_H
#define HASH_H

/*
 * hash.h - Tabela hash do projeto (M0).
 *
 * Parte 1: função de hash sobre bytes.
 * Parte 2: structs, criar, inserir, buscar e liberar.
 * Parte 3: ht_add (contador), ht_count e ht_foreach (percorrer).
 *
 * As chaves são SEQUÊNCIAS DE BYTES com tamanho explícito, não strings:
 *   IPv4  -> 4 bytes, como chegam no pacote
 *   MAC   -> 6 bytes (podem conter 0x00 no meio)
 *   fluxo -> IPs + portas + protocolo, montados em um buffer
 *
 * O valor é um contador de 64 bits (pacotes ou bytes, no M2).
 *
 * Colisões: encadeamento separado. Cada bucket é uma lista ligada de nós.
 */

#include <stddef.h>   /* size_t */
#include <stdint.h>   /* uint8_t, uint64_t */

/* Capacidade usada quando ht_create recebe 0. É primo: veja a Parte 1. */
#define HT_DEFAULT_CAPACITY 101

/* Um nó da lista ligada de um bucket. */
typedef struct HashEntry {
    uint8_t *key;            /* cópia própria da chave (alocada com malloc) */
    size_t key_len;          /* quantos bytes a chave tem */
    uint64_t value;
    struct HashEntry *next;  /* próximo nó no mesmo bucket, ou NULL */
} HashEntry;

/* A tabela. */
typedef struct {
    HashEntry **buckets;     /* vetor de 'capacity' ponteiros (cabeças das listas) */
    size_t capacity;         /* quantos buckets existem */
    size_t count;            /* quantas chaves estão guardadas */
} HashTable;

/*
 * Calcula o hash FNV-1a de 64 bits dos 'len' bytes que começam em 'data'.
 * 'data' só pode ser NULL se 'len' for 0.
 */
uint64_t ht_hash_bytes(const void *data, size_t len);

/*
 * Cria uma tabela vazia com 'capacity' buckets.
 * capacity == 0 usa HT_DEFAULT_CAPACITY. Prefira números primos (Parte 1).
 * Retorna NULL se faltar memória.
 * Quem chamou é dono da tabela e deve liberá-la com ht_free.
 */
HashTable *ht_create(size_t capacity);

/*
 * Insere a chave (key_len bytes a partir de 'key') com o valor.
 * Se a chave já existe, só atualiza o valor.
 * A tabela guarda uma CÓPIA dos bytes: o buffer de quem chamou pode ser
 * reutilizado ou liberado logo depois.
 * Retorna 0 em sucesso, -1 em erro (ht ou key NULL, key_len 0, sem memória).
 */
int ht_insert(HashTable *ht, const void *key, size_t key_len, uint64_t value);

/*
 * Soma 'delta' ao valor da chave. Se a chave não existe, cria valendo 'delta'.
 * É a operação de contador do M2: contar um pacote = ht_add(..., 1),
 * contar bytes = ht_add(..., tamanho). Faz UMA busca e UM cálculo de hash
 * (o par ht_get + ht_insert faria duas buscas).
 * Retorna 0 em sucesso, -1 em erro (mesmas regras de ht_insert).
 */
int ht_add(HashTable *ht, const void *key, size_t key_len, uint64_t delta);

/* Quantas chaves a tabela guarda (0 se ht for NULL). */
size_t ht_count(const HashTable *ht);

/*
 * Procura a chave. Se achar, escreve o valor em *out e retorna 1.
 * Se não achar (ou com argumento inválido), retorna 0 e não mexe em *out.
 */
int ht_get(const HashTable *ht, const void *key, size_t key_len, uint64_t *out);

/*
 * Tipo "ponteiro para função" usado pelo ht_foreach.
 * Lê-se assim: HtVisitFn é um ponteiro para uma função que recebe
 * (chave, tamanho da chave, valor, user) e não retorna nada.
 * 'user' é um ponteiro livre: o ht_foreach só o repassa, sem olhar dentro.
 * Serve para a função de visita acessar os dados de quem chamou
 * (um total, um vetor de "top hosts", etc.).
 */
typedef void (*HtVisitFn)(const uint8_t *key, size_t key_len,
                          uint64_t value, void *user);

/*
 * Chama fn(key, key_len, value, user) uma vez para cada chave da tabela.
 * A ordem das chaves é a dos buckets, ou seja, sem ordem útil.
 * A função de visita NÃO pode inserir nem remover chaves durante o percurso.
 * Os bytes da chave pertencem à tabela: só leia, não guarde o ponteiro
 * depois que a tabela for liberada.
 */
void ht_foreach(const HashTable *ht, HtVisitFn fn, void *user);

/*
 * Libera toda a memória da tabela: chaves, nós, vetor e a própria struct.
 * Aceita NULL sem fazer nada (igual ao free()).
 * Depois da chamada, o ponteiro 'ht' não pode mais ser usado.
 */
void ht_free(HashTable *ht);

#endif /* HASH_H */
