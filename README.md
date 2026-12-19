# mini-tcpdump + ping em C

Projeto de estudo: um analisador de pacotes (no estilo do `tcpdump`) e um `ping`
escritos do zero em C11, sem `libpcap` e sem bibliotecas externas.

O objetivo é aprender na prática como os pacotes são organizados byte a byte
(Ethernet, IPv4, TCP, UDP, ICMP, ARP) e como o Linux entrega esses pacotes para
um programa (raw sockets).

> **Status:** em desenvolvimento. M0 concluído; próximo: M1.

## Roteiro

| Marco | Conteúdo | Status |
|---|---|---|
| M0 | Tabela hash em C (base para as estatísticas) | concluído |
| M1 | Parser de arquivos `.pcap` offline: Ethernet e IPv4 | pendente |
| M2 | TCP, UDP, ICMP e ARP, filtros e estatísticas | pendente |
| M3 | Captura ao vivo com raw socket (`AF_PACKET`) | pendente |
| M4 | `ping` próprio com ICMP (checksum e RTT) | pendente |
| M5 | README final, demo e post | pendente |

### M0: tabela hash

| Parte | Conteúdo | Status |
|---|---|---|
| 1 | Função de hash FNV-1a sobre bytes e testes de distribuição | feita |
| 2 | Structs, criação, inserção, busca e liberação | feita |
| 3 | `ht_add` (contador), `ht_count` e `ht_foreach` (percorrer) | feita |
| 4 | Stress test: 100 mil `ht_add` aleatórios comparados com um modelo de busca linear | feita |

**Ficaram de fora de propósito:**

- **Remoção:** não é usada por nenhum marco atual. As estatísticas só somam.
- **Redimensionamento:** com 101 buckets, a tabela atende com folga os `.pcap`
  de teste. Volta se a captura ao vivo do M3 encher a tabela, e então com uma
  medição real para justificar. O caminho já está escolhido: crescer pela
  lista de primos (101, 211, 431, 863...).

### API da tabela (`include/hash.h`)

| Função | O que faz |
|---|---|
| `ht_create(capacity)` | cria a tabela (0 = 101 buckets) |
| `ht_insert(ht, key, len, value)` | insere ou sobrescreve |
| `ht_add(ht, key, len, delta)` | soma `delta` (ou cria valendo `delta`) com uma busca só |
| `ht_get(ht, key, len, &out)` | busca; retorna 1 se achou |
| `ht_count(ht)` | quantidade de chaves |
| `ht_foreach(ht, fn, user)` | chama `fn` para cada chave |
| `ht_free(ht)` | libera tudo |

## Estrutura

```
include/   headers (.h): tipos e protótipos
src/       implementações (.c)
tests/     testes unitários
tools/     ferramentas auxiliares (gerador de .pcap, a partir do M1)
build/     binários gerados (não versionado)
```

## Como compilar e testar

Requisitos: Linux, `gcc` e `make`.

```bash
make test    # compila e roda os testes
make asan    # roda os testes com AddressSanitizer + UBSan
make clean   # apaga a pasta build/
```

O código compila com `-std=c11 -Wall -Wextra -Wpedantic`, sem warnings.

## Decisões de design até agora

- **Chaves como bytes, não strings.** No pacote, o IP chega como 4 bytes binários
  e o MAC como 6 bytes, que podem conter `0x00`. Por isso o hash recebe
  `(ponteiro, tamanho)` e não depende de `'\0'`.
- **FNV-1a de 64 bits.** É simples e validado contra os valores oficiais.
- **Cuidado com tamanho potência de 2.** Com `hash % 16`, o FNV-1a ignora os
  4 bits altos de cada byte da chave: `10.0.0.1`, `10.0.0.17`, `10.0.0.33`...
  caem todos no mesmo bucket. Teste com 10.000 IPs em que só os bits altos
  variam: com `% 16`, todos caem em **1** bucket; com `% 101`, cada bucket fica
  entre 89 e 111 (média 99). Por isso a capacidade é um número primo (101).
- **Colisões por encadeamento separado.** Cada bucket é uma lista ligada; o
  nó novo entra no início da lista (O(1)).
- **A tabela copia a chave.** No parser, a chave é montada em um buffer
  reutilizado a cada pacote; sem a cópia, todas as chaves mudariam juntas.
- **Chaves iguais = mesmo tamanho e mesmos bytes.** O tamanho é comparado
  antes do `memcmp`, que senão poderia ler além do fim da chave menor.
- **Teste contra modelo.** O stress test faz as mesmas operações na tabela e
  num vetor com busca linear e compara tudo no final. Validado com sabotagem:
  ao remover a comparação de tamanho, o teste acusa centenas de divergências.
