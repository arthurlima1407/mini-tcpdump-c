# mini-tcpdump + ping em C

Projeto de estudo: um analisador de pacotes (no estilo do `tcpdump`) e um `ping`
escritos do zero em C11, sem `libpcap` e sem bibliotecas externas.

O objetivo é aprender na prática como os pacotes são organizados byte a byte
(Ethernet, IPv4, TCP, UDP, ICMP, ARP) e como o Linux entrega esses pacotes para
um programa (raw sockets).

> **Status:** em desenvolvimento. M0 concluído; M1 no degrau 2 de 4 (pacotes lidos em sequência).

## Roteiro

| Marco | Conteúdo | Status |
|---|---|---|
| M0 | Tabela hash em C (base para as estatísticas) | concluído |
| M1 | Parser de arquivos `.pcap` offline: Ethernet e IPv4 | em andamento |
| M2 | TCP, UDP, ICMP e ARP, filtros e estatísticas | pendente |
| M5 | README final, demo e post | pendente |
| M3 | Captura ao vivo com raw socket (`AF_PACKET`) | pendente |
| M4 | `ping` próprio com ICMP (checksum e RTT) | fora do plano atual |

A tabela segue a ordem de execução: o README final vem antes da captura ao vivo.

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

### M1: leitura de `.pcap`

Especificação seguida: [draft-ietf-opsawg-pcap](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/)
(Internet-Draft do IETF; ainda não publicado como RFC).

| Degrau | Conteúdo | Status |
|---|---|---|
| 1 | Cabeçalho global: magic, ordem de bytes, versão, snaplen, linktype | feito |
| 2 | Registros de pacote (16 bytes + dados) e validação de tamanhos | feito |
| 3 | Ethernet: MACs e EtherType | pendente |
| 4 | IPv4: versão, IHL, tamanho, TTL, protocolo, IPs, checksum | pendente |

Cada degrau só fecha com os casos de borda testados (quadro curto, tamanhos falsos, campos inválidos).

**Ficou de fora de propósito:**

- **Gerador de `.pcap` como programa separado:** os testes montam os próprios arquivos.

Os números do arquivo são lidos byte a byte com deslocamentos (`pcap_read_u16`/`pcap_read_u32`),
na ordem indicada pelo magic, sem depender da ordem da máquina que lê.

O `caplen` de cada pacote é recusado acima de 262144 bytes (o limite do tcpdump), seja qual
for o `snaplen`: os dois vêm do mesmo arquivo e podem ser falsos. A leitura distingue o fim
normal (0 bytes onde começaria um pacote) de um arquivo cortado no meio de um pacote.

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
tests/     testes unitários (check.h: macro CHECK compartilhada)
           e test_minidump.sh, que confere mensagens e códigos de saída do programa
samples/   capturas de exemplo baixadas (não versionado)
build/     binários gerados (não versionado)
```

## Como compilar e testar

Requisitos: Linux, `gcc` e `make`.

```bash
make         # compila o minidump e os testes
make test    # compila e roda os testes
make asan    # roda os testes com AddressSanitizer + UBSan
make clean   # apaga a pasta build/
```

O código compila com `-std=c11 -Wall -Wextra -Wpedantic`, sem warnings.

### Capturas de exemplo

Duas capturas pequenas da [página de exemplos do Wireshark](https://wiki.wireshark.org/SampleCaptures)
(não versionadas):

```bash
mkdir -p samples
curl -L -o samples/http.cap https://wiki.wireshark.org/uploads/27707187aeb30df68e70c8fb9d614981/http.cap
curl -L -o samples/dns.cap https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/dns.cap
```

```bash
./build/minidump samples/http.cap
```

```
    1  1084443427.311224  62 bytes
    2  1084443428.222534  62 bytes
...
43 pacotes, 25091 bytes capturados
```

Os horários e tamanhos podem ser comparados com `tcpdump -tt -r samples/http.cap`.
O total é a soma dos bytes gravados no arquivo; o "Data size" do `capinfos` soma o
tamanho original dos pacotes, e os dois só diferem quando a captura cortou pacotes.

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
