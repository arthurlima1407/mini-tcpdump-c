/*
Leitura do formato .pcap (M1): cabecalho global e cabecalho de cada pacote.
As funcoes de parse trabalham sobre um buffer de bytes e nao sobre um FILE*:
assim elas podem ser testadas com vetores montados a mao, sem criar arquivos.
So o pcap_read_packet mexe com o arquivo.
*/

#include "pcap.h"

/*
monta o numero byte a byte com deslocamentos, em vez de fazer *(uint32_t *)p.
o cast funcionaria "por sorte": depende da ordem de bytes desta maquina, e ler um
uint32_t de um endereco desalinhado (ou por um ponteiro de outro tipo) e undefined behavior.
*/
uint16_t pcap_read_u16(const uint8_t *p, int big_endian)
{
    if (big_endian) {
        return (uint16_t)((p[0] << 8) | p[1]);
    }
    return (uint16_t)((p[1] << 8) | p[0]);
}

uint32_t pcap_read_u32(const uint8_t *p, int big_endian)
{
    if (big_endian) {
        return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
             | ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
    }
    return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[1] << 8)  |  (uint32_t)p[0];
}

/*
o magic e comparado como sequencia de bytes (secao 4.1 da especificacao):
  a1 b2 c3 d4 = big-endian, microssegundos      d4 c3 b2 a1 = little-endian, microssegundos
  a1 b2 3c 4d = big-endian, nanossegundos       4d 3c b2 a1 = little-endian, nanossegundos
devolve 1 e preenche os dois flags se reconhecer, senao 0.
*/
static int parse_magic(const uint8_t *m, int *big_endian, int *nanoseconds)
{
    if (m[0] == 0xa1 && m[1] == 0xb2 && m[2] == 0xc3 && m[3] == 0xd4) {
        *big_endian = 1; *nanoseconds = 0; return 1;
    }
    if (m[0] == 0xd4 && m[1] == 0xc3 && m[2] == 0xb2 && m[3] == 0xa1) {
        *big_endian = 0; *nanoseconds = 0; return 1;
    }
    if (m[0] == 0xa1 && m[1] == 0xb2 && m[2] == 0x3c && m[3] == 0x4d) {
        *big_endian = 1; *nanoseconds = 1; return 1;
    }
    if (m[0] == 0x4d && m[1] == 0x3c && m[2] == 0xb2 && m[3] == 0xa1) {
        *big_endian = 0; *nanoseconds = 1; return 1;
    }
    return 0;
}

/*
layout do cabecalho (offsets em bytes):
  0 magic | 4 versao major | 6 versao minor | 8 e 12 reservados | 16 snaplen | 20 linktype
o campo de 32 bits do offset 20, do bit mais alto para o mais baixo, e:
  4 bits FCS len | 1 bit R | 1 bit P | 10 bits reservados | 16 bits linktype
*/
int pcap_parse_file_header(const uint8_t *buf, size_t len, PcapFileHeader *out)
{
    if (len < PCAP_FILE_HEADER_LEN) {
        return PCAP_ERR_SHORT;
    }

    if (!parse_magic(buf, &out->big_endian, &out->nanoseconds)) {
        // um .pcapng comeca com o bloco 0x0A0D0D0A, que e igual nas duas ordens
        if (buf[0] == 0x0a && buf[1] == 0x0d && buf[2] == 0x0d && buf[3] == 0x0a) {
            return PCAP_ERR_PCAPNG;
        }
        return PCAP_ERR_MAGIC;
    }

    int be = out->big_endian;
    out->version_major = pcap_read_u16(buf + 4, be);
    out->version_minor = pcap_read_u16(buf + 6, be);
    out->snaplen       = pcap_read_u32(buf + 16, be);
    uint32_t link      = pcap_read_u32(buf + 20, be);   // offsets 8 e 12 sao ignorados

    if (out->version_major != 2) {
        return PCAP_ERR_VERSION;
    }
    if (out->snaplen == 0) {
        return PCAP_ERR_SNAPLEN;
    }

    unsigned r_bit    = (link >> 27) & 0x1;
    unsigned reserved = (link >> 16) & 0x3FF;
    if (r_bit != 0 || reserved != 0) {
        return PCAP_ERR_RESERVED;
    }

    out->linktype    = (uint16_t)(link & 0xFFFF);
    out->fcs_present = (int)((link >> 26) & 0x1);
    out->fcs_len     = out->fcs_present ? ((link >> 28) & 0xF) * 2 : 0;   // em palavras de 2 bytes
    return PCAP_OK;
}

/*
layout (offsets em bytes): 0 segundos | 4 fracao | 8 caplen | 12 tamanho original
o caplen vai dizer quantos bytes ler em seguida, entao e o campo perigoso: o limite e nosso
e fixo, porque o snaplen vem do mesmo arquivo e pode ser tao falso quanto o caplen.
*/
int pcap_parse_record_header(const uint8_t *buf, size_t len, int big_endian,
                             PcapRecordHeader *out)
{
    if (len < PCAP_RECORD_HEADER_LEN) {
        return PCAP_ERR_TRUNCATED;
    }

    out->ts_sec  = pcap_read_u32(buf, big_endian);
    out->ts_frac = pcap_read_u32(buf + 4, big_endian);
    out->caplen  = pcap_read_u32(buf + 8, big_endian);
    out->origlen = pcap_read_u32(buf + 12, big_endian);

    if (out->caplen > PCAP_MAX_CAPLEN) {
        return PCAP_ERR_CAPLEN;
    }
    return PCAP_OK;
}

/*
o fread devolve menos bytes que o pedido em tres casos, e cada um tem um significado:
  falha do sistema (ferror)              -> PCAP_ERR_IO
  0 bytes no lugar de um cabecalho       -> PCAP_EOF, o arquivo acabou entre dois pacotes
  qualquer outra quantidade              -> PCAP_ERR_TRUNCATED, acabou no meio de um pacote
*/
int pcap_read_packet(FILE *fp, int big_endian, PcapRecordHeader *rec, uint8_t *data)
{
    uint8_t header[PCAP_RECORD_HEADER_LEN];
    size_t n = fread(header, 1, sizeof(header), fp);
    if (ferror(fp)) {
        return PCAP_ERR_IO;
    }
    if (n == 0) {
        return PCAP_EOF;
    }

    int rc = pcap_parse_record_header(header, n, big_endian, rec);
    if (rc != PCAP_OK) {
        return rc;
    }

    // aqui caplen <= PCAP_MAX_CAPLEN, garantido pelo parse: cabe em data
    n = fread(data, 1, rec->caplen, fp);
    if (ferror(fp)) {
        return PCAP_ERR_IO;
    }
    if (n < rec->caplen) {
        return PCAP_ERR_TRUNCATED;
    }
    return PCAP_OK;
}

const char *pcap_strerror(int code)
{
    switch (code) {
    case PCAP_EOF:          return "fim do arquivo";
    case PCAP_OK:           return "ok";
    case PCAP_ERR_SHORT:    return "arquivo menor que o cabecalho de 24 bytes";
    case PCAP_ERR_MAGIC:    return "magic number desconhecido: nao e um arquivo .pcap";
    case PCAP_ERR_PCAPNG:   return "arquivo .pcapng (outro formato); converta com: editcap -F pcap entrada.pcapng saida.pcap";
    case PCAP_ERR_VERSION:  return "versao do formato diferente de 2.x";
    case PCAP_ERR_SNAPLEN:  return "snaplen igual a 0 (proibido pela especificacao)";
    case PCAP_ERR_RESERVED: return "bits reservados do campo de linktype diferentes de 0";
    case PCAP_ERR_TRUNCATED: return "o arquivo acaba no meio de um pacote";
    case PCAP_ERR_CAPLEN:   return "tamanho de pacote acima do limite de 262144 bytes";
    case PCAP_ERR_IO:       return "falha do sistema ao ler o arquivo";
    default:                return "erro desconhecido";
    }
}

// valores do registro de linktypes (draft-ietf-opsawg-pcaplinktype)
const char *pcap_linktype_name(uint16_t linktype)
{
    switch (linktype) {
    case 0:   return "BSD loopback";
    case 1:   return "Ethernet";
    case 101: return "IP puro (sem enlace)";
    case 105: return "IEEE 802.11 (Wi-Fi)";
    case 113: return "Linux cooked (SLL)";
    case 276: return "Linux cooked v2 (SLL2)";
    default:  return "desconhecido";
    }
}
