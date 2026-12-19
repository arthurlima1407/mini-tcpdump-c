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

#define PCAP_FILE_HEADER_LEN 24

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

enum {
    PCAP_OK           =  0,
    PCAP_ERR_SHORT    = -1,  // menos de 24 bytes
    PCAP_ERR_MAGIC    = -2,  // nao e um .pcap
    PCAP_ERR_PCAPNG   = -3,  // e um .pcapng (outro formato)
    PCAP_ERR_VERSION  = -4,  // versao diferente de 2.x
    PCAP_ERR_SNAPLEN  = -5,  // snaplen 0
    PCAP_ERR_RESERVED = -6   // bits reservados do campo de linktype diferentes de 0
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

// mensagem de erro para um codigo PCAP_ERR_*
const char *pcap_strerror(int code);

// nome legivel de alguns linktypes comuns ("desconhecido" para os outros)
const char *pcap_linktype_name(uint16_t linktype);

#endif
