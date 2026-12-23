/*
minidump: mini tcpdump do projeto.
M1: abre um .pcap, mostra o cabecalho global e uma linha por pacote.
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

// magic sao os 4 primeiros bytes do arquivo, mostrados como estao gravados
static void print_file_header(const char *path, const uint8_t *magic, const PcapFileHeader *hdr)
{
    int host_be = host_is_big_endian();

    printf("arquivo:      %s\n", path);
    printf("magic:        %02x %02x %02x %02x -> %s, timestamps em %s\n",
           magic[0], magic[1], magic[2], magic[3], endian_name(hdr->big_endian),
           hdr->nanoseconds ? "nanossegundos" : "microssegundos");
    printf("esta maquina: %s (%s)\n", endian_name(host_be),
           host_be == hdr->big_endian ? "mesma ordem do arquivo" : "ordem invertida: os numeros precisam ser trocados");
    printf("versao:       %u.%u\n", (unsigned)hdr->version_major, (unsigned)hdr->version_minor);
    printf("snaplen:      %u\n", (unsigned)hdr->snaplen);
    printf("linktype:     %u (%s)\n", (unsigned)hdr->linktype, pcap_linktype_name(hdr->linktype));
    if (hdr->fcs_len > 0) {
        printf("fcs:          %u bytes no fim de cada quadro\n", hdr->fcs_len);
    }
}

// a fracao precisa de zeros a esquerda: 42 microssegundos e .000042, nao .42
static void print_packet(unsigned long long number, const PcapRecordHeader *rec, int nanoseconds)
{
    if (nanoseconds) {
        printf("%5llu  %u.%09u", number, (unsigned)rec->ts_sec, (unsigned)rec->ts_frac);
    } else {
        printf("%5llu  %u.%06u", number, (unsigned)rec->ts_sec, (unsigned)rec->ts_frac);
    }
    printf("  %u bytes", (unsigned)rec->caplen);
    if (rec->caplen < rec->origlen) {
        printf(" (de %u na rede: cortado na captura)", (unsigned)rec->origlen);
    }
    printf("\n");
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

    // ler menos de 24 bytes pode ser arquivo curto ou falha do sistema: o ferror separa os dois
    if (ferror(fp)) {
        perror(argv[1]);
        fclose(fp);
        return 1;
    }

    PcapFileHeader hdr;
    int rc = pcap_parse_file_header(buf, n, &hdr);
    if (rc != PCAP_OK) {
        fprintf(stderr, "%s: %s\n", argv[1], pcap_strerror(rc));
        fclose(fp);
        return 1;
    }

    // o arquivo e um .pcap valido, mas este programa so sabe decodificar Ethernet
    if (hdr.linktype != PCAP_LINKTYPE_ETHERNET) {
        fprintf(stderr, "%s: linktype %u nao suportado, so Ethernet [%s]\n",
                argv[1], (unsigned)hdr.linktype, pcap_linktype_name(hdr.linktype));
        fclose(fp);
        return 1;
    }

    print_file_header(argv[1], buf, &hdr);
    printf("\n");

    /*
    static dentro da funcao: a memoria existe durante o programa inteiro (fica no .bss),
    mas o nome so e visivel aqui. o tamanho e fixo e conhecido na compilacao, entao nao ha
    malloc para falhar nem free para esquecer, e os 256 KB nao ocupam a pilha.
    */
    static uint8_t packet[PCAP_MAX_CAPLEN];
    PcapRecordHeader rec;
    unsigned long long count = 0;
    unsigned long long bytes = 0;

    while ((rc = pcap_read_packet(fp, hdr.big_endian, &rec, packet)) == PCAP_OK) {
        count++;
        bytes += rec.caplen;
        print_packet(count, &rec, hdr.nanoseconds);
    }
    fclose(fp);

    printf("\n%llu pacotes, %llu bytes capturados\n", count, bytes);

    // os pacotes ate aqui foram mostrados; o erro diz em qual pacote a leitura parou
    if (rc != PCAP_EOF) {
        fprintf(stderr, "%s: pacote %llu: %s\n", argv[1], count + 1, pcap_strerror(rc));
        return 1;
    }

    // o printf so enche um buffer: o fflush grava o resto e o ferror lembra falhas anteriores
    if (fflush(stdout) != 0 || ferror(stdout)) {
        fprintf(stderr, "minidump: falha ao gravar a saida\n");
        return 1;
    }
    return 0;
}
