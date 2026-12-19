/*
Mini "framework" de testes, compartilhado pelos programas de tests/.
CHECK conta as verificacoes e mostra arquivo, linha e expressao de cada uma que falhar.
check_summary imprime o total e devolve o codigo de saida do main (0 = tudo passou).
*/
#ifndef CHECK_H
#define CHECK_H

#include <stdio.h>

static int checks = 0;
static int failures = 0;

// #cond vira o texto da expressao; o do/while(0) faz a macro valer como um comando so
#define CHECK(cond)                                                    \
    do {                                                               \
        checks++;                                                      \
        if (!(cond)) {                                                 \
            failures++;                                                \
            printf("  FALHOU %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                              \
    } while (0)

static int check_summary(void)
{
    printf("\n%d checks, %d falhas\n", checks, failures);
    return failures == 0 ? 0 : 1;
}

#endif
