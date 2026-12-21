/*
Leitura do formato .pcap classico (M1), sem libpcap.
Especificacao: draft-ietf-opsawg-pcap (IETF).
O arquivo comeca com um cabecalho global de 24 bytes; depois vem um registro por pacote
(16 bytes de cabecalho + os bytes do pacote).
Os numeros do arquivo estao na ordem de bytes da maquina que gravou, e o magic number diz qual e.
*/
#ifndef PCAP_H
#define PCAP_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define PCAP_FILE_HEADER_LEN   24
#define PCAP_RECORD_HEADER_LEN 16

// maior pacote aceito, em bytes (mesmo limite do tcpdump). nao depende do snaplen do arquivo
#define PCAP_MAX_CAPLEN 262144

#define PCAP_LINKTYPE_ETHERNET 1

typedef struct {
    int big_endian;          // 1 se os numeros do arquivo estao em big-endian
    int nanoseconds;         // 1 se os timestamps sao em nanossegundos (senao micro)
    uint16_t version_major;
    uint16_t version_minor;
    uint32_t snaplen;        // maximo de bytes guardados de cada pacote
    uint16_t linktype;       // tipo de enlace dos pacotes (1 = Ethernet)
    int fcs_present;         // bit P: o FCS dos quadros foi guardado junto
    unsigned fcs_len;        // tamanho do FCS em bytes, se fcs_present
} PcapFileHeader;

typedef struct {
    uint32_t ts_sec;         // segundos desde 1970-01-01 00:00:00 UTC
    uint32_t ts_frac;        // micro ou nanossegundos, conforme o magic do arquivo
    uint32_t caplen;         // bytes do pacote guardados no arquivo
    uint32_t origlen;        // tamanho do pacote na rede (maior que caplen se foi cortado)
} PcapRecordHeader;

enum {
    PCAP_EOF          =  1,  // nao ha mais pacotes: fim normal, nao e erro
    PCAP_OK           =  0,
    PCAP_ERR_SHORT    = -1,  // menos de 24 bytes
    PCAP_ERR_MAGIC    = -2,  // nao e um .pcap
    PCAP_ERR_PCAPNG   = -3,  // e um .pcapng (outro formato)
    PCAP_ERR_VERSION  = -4,  // versao diferente de 2.x
    PCAP_ERR_SNAPLEN  = -5,  // snaplen 0
    PCAP_ERR_RESERVED = -6,  // bits reservados do campo de linktype diferentes de 0
    PCAP_ERR_TRUNCATED = -7, // o arquivo acaba no meio de um pacote
    PCAP_ERR_CAPLEN   = -8,  // caplen acima de PCAP_MAX_CAPLEN
    PCAP_ERR_IO       = -9   // o sistema falhou ao ler (disco, permissao...)
};

// le um inteiro de 2 ou 4 bytes na ordem indicada, sem depender da ordem desta maquina
uint16_t pcap_read_u16(const uint8_t *p, int big_endian);
uint32_t pcap_read_u32(const uint8_t *p, int big_endian);

/*
interpreta os primeiros bytes de um arquivo como cabecalho global.
buf tem len bytes lidos do inicio do arquivo; a funcao so le se len >= 24.
devolve PCAP_OK e preenche *out, ou um codigo PCAP_ERR_* (e *out fica indefinido).
*/
int pcap_parse_file_header(const uint8_t *buf, size_t len, PcapFileHeader *out);

/*
interpreta os 16 bytes do cabecalho de um pacote. big_endian vem do PcapFileHeader.
devolve PCAP_OK e preenche *out, PCAP_ERR_TRUNCATED se len < 16,
ou PCAP_ERR_CAPLEN se o pacote passar do limite. depois de PCAP_OK, caplen <= PCAP_MAX_CAPLEN.
*/
int pcap_parse_record_header(const uint8_t *buf, size_t len, int big_endian,
                             PcapRecordHeader *out);

/*
le o proximo pacote de fp, que deve estar no inicio de um registro (logo depois dos 24 bytes
do cabecalho global, ou onde a chamada anterior parou).
data precisa ter PCAP_MAX_CAPLEN bytes; o pacote ocupa os primeiros rec->caplen.
devolve PCAP_OK, PCAP_EOF quando os pacotes acabam, ou um codigo PCAP_ERR_*.
depois de um erro nao da para continuar: a posicao do proximo pacote se perdeu.
*/
int pcap_read_packet(FILE *fp, int big_endian, PcapRecordHeader *rec, uint8_t *data);

// mensagem de erro para um codigo PCAP_ERR_*
const char *pcap_strerror(int code);

// nome legivel de alguns linktypes comuns ("desconhecido" para os outros)
const char *pcap_linktype_name(uint16_t linktype);

#endif
