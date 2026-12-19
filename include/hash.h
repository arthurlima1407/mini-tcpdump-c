#ifndef HASH_H
#define HASH_H

/*
 * hash.h - Tabela hash do projeto (M0).
 *
 * Parte 1: só a função de hash.
 * Nas próximas partes entram as structs e as funções da tabela.
 *
 * As chaves são SEQUÊNCIAS DE BYTES com tamanho explícito, não strings:
 *   IPv4 -> 4 bytes, como chegam no pacote
 *   MAC  -> 6 bytes (podem conter 0x00 no meio)
 *   fluxo -> struct com IPs + portas + protocolo
 * Assim não precisamos converter nada para texto só para calcular o hash.
 */

#include <stddef.h>   /* size_t */
#include <stdint.h>   /* uint64_t */

/*
 * Calcula o hash FNV-1a de 64 bits dos 'len' bytes que começam em 'data'.
 * - Lê exatamente 'len' bytes; um byte 0x00 é um byte como qualquer outro.
 * - Mesmos bytes -> mesmo hash, sempre.
 * - 'data' só pode ser NULL se 'len' for 0.
 */
uint64_t ht_hash_bytes(const void *data, size_t len);

#endif /* HASH_H */
