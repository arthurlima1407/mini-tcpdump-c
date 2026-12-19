/*
 * hash.c - Implementação da tabela hash (M0).
 *
 * Parte 1: função de hash FNV-1a 64 bits sobre bytes.
 */

#include "hash.h"

/* Constantes oficiais do FNV-1a de 64 bits. */
#define FNV_OFFSET_BASIS 14695981039346656037ULL
#define FNV_PRIME        1099511628211ULL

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
