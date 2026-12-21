/*
minidump: mini tcpdump do projeto.
M1, degrau 1: abre um .pcap, le o cabecalho global e mostra o que ele diz.
Uso: ./build/minidump arquivo.pcap
*/

#include "pcap.h"

#include <stdio.h>

/*
descobre a ordem de bytes desta maquina: guarda o numero 1 em 2 bytes e olha o primeiro.
em little-endian o byte menos significativo (01) vem primeiro na memoria.
ler um objeto pelos seus bytes com unsigned char * e permitido pelo padrao.
*/
static int host_is_big_endian(void)
{
    uint16_t one = 1;
    const unsigned char *p = (const unsigned char *)&one;
    return p[0] == 0;
}

static const char *endian_name(int big_endian)
{
    return big_endian ? "big-endian" : "little-endian";
}

int main(int argc, char *argv[])
{
    if (argc != 2) {
        fprintf(stderr, "uso: %s arquivo.pcap\n", argv[0]);
        return 2;
    }

    // "rb": modo binario. no Linux nao muda nada, mas no Windows o "r" converteria \r\n
    FILE *fp = fopen(argv[1], "rb");
    if (fp == NULL) {
        perror(argv[1]);   // mostra o motivo do sistema (arquivo nao existe, sem permissao...)
        return 1;
    }

    uint8_t buf[PCAP_FILE_HEADER_LEN];
    size_t n = fread(buf, 1, sizeof(buf), fp);   // devolve quantos bytes conseguiu ler
    fclose(fp);

    PcapFileHeader hdr;
    int rc = pcap_parse_file_header(buf, n, &hdr);
    if (rc != PCAP_OK) {
        fprintf(stderr, "%s: %s\n", argv[1], pcap_strerror(rc));
        return 1;
    }

    // o arquivo e um .pcap valido, mas este programa so sabe decodificar Ethernet
    if (hdr.linktype != PCAP_LINKTYPE_ETHERNET) {
        fprintf(stderr, "%s: linktype %u nao suportado, so Ethernet [%s]\n",
                argv[1], (unsigned)hdr.linktype, pcap_linktype_name(hdr.linktype));
        return 1;
    }

    int host_be = host_is_big_endian();

    printf("arquivo:      %s\n", argv[1]);
    printf("magic:        %02x %02x %02x %02x -> %s, timestamps em %s\n",
           buf[0], buf[1], buf[2], buf[3], endian_name(hdr.big_endian),
           hdr.nanoseconds ? "nanossegundos" : "microssegundos");
    printf("esta maquina: %s (%s)\n", endian_name(host_be),
           host_be == hdr.big_endian ? "mesma ordem do arquivo" : "ordem invertida: os numeros precisam ser trocados");
    printf("versao:       %u.%u\n", (unsigned)hdr.version_major, (unsigned)hdr.version_minor);
    printf("snaplen:      %u\n", (unsigned)hdr.snaplen);
    printf("linktype:     %u (%s)\n", (unsigned)hdr.linktype, pcap_linktype_name(hdr.linktype));
    if (hdr.fcs_len > 0) {
        printf("fcs:          %u bytes no fim de cada quadro\n", hdr.fcs_len);
    }
    return 0;
}
