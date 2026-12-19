# mini-tcpdump + ping em C

Projeto de estudo: um analisador de pacotes (no estilo do `tcpdump`) e um `ping`
escritos do zero em C11, sem `libpcap` e sem bibliotecas externas.

O objetivo é aprender na prática como os pacotes são organizados byte a byte
(Ethernet, IPv4, TCP, UDP, ICMP, ARP) e como o Linux entrega esses pacotes para
um programa (raw sockets).

> **Status:** em desenvolvimento, marco M0 (parte 1 de 5).

## Roteiro

| Marco | Conteúdo | Status |
|---|---|---|
| M0 | Tabela hash em C (base para as estatísticas) | em andamento (parte 1/5) |
| M1 | Parser de arquivos `.pcap` offline: Ethernet e IPv4 | pendente |
| M2 | TCP, UDP, ICMP e ARP, filtros e estatísticas | pendente |
| M3 | Captura ao vivo com raw socket (`AF_PACKET`) | pendente |
| M4 | `ping` próprio com ICMP (checksum e RTT) | pendente |
| M5 | README final, demo e post | pendente |

### M0: tabela hash

| Parte | Conteúdo | Status |
|---|---|---|
| 1 | Função de hash FNV-1a sobre bytes e testes de distribuição | feita |
| 2 | Structs, criação, inserção, busca e liberação | pendente |
| 3 | Remoção | pendente |
| 4 | Fator de carga e redimensionamento | pendente |
| 5 | Stress test e revisão final | pendente |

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
  caem todos no mesmo bucket. Os testes documentam isso. A forma de resolver
  (capacidade com número primo ou mistura de bits) será decidida na parte 4.
