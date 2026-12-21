/*
Testes do leitor de .pcap (M1).
Degrau 1: leitura de inteiros nas duas ordens e cabecalho global.
Degrau 2: cabecalho de cada pacote e leitura em sequencia.
Os cabecalhos sao montados em vetores; a leitura em sequencia usa arquivos temporarios (tmpfile).
*/

#include "pcap.h"
#include "check.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// grava um inteiro na ordem pedida (o inverso do pcap_read_*), para montar cabecalhos de teste
static void put_u16(uint8_t *p, uint16_t v, int big_endian)
{
    if (big_endian) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
    else            { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
}

static void put_u32(uint8_t *p, uint32_t v, int big_endian)
{
    for (int i = 0; i < 4; i++) {
        int shift = big_endian ? 8 * (3 - i) : 8 * i;
        p[i] = (uint8_t)(v >> shift);
    }
}

// monta um cabecalho global de 24 bytes; o magic e gravado na mesma ordem dos outros campos
static void make_header(uint8_t h[PCAP_FILE_HEADER_LEN], int big_endian, int nanoseconds,
                        uint16_t major, uint16_t minor, uint32_t snaplen, uint32_t link)
{
    memset(h, 0, PCAP_FILE_HEADER_LEN);
    put_u32(h, nanoseconds ? 0xa1b23c4dU : 0xa1b2c3d4U, big_endian);
    put_u16(h + 4, major, big_endian);
    put_u16(h + 6, minor, big_endian);
    put_u32(h + 16, snaplen, big_endian);
    put_u32(h + 20, link, big_endian);
}

static void test_read_integers(void)
{
    printf("test_read_integers\n");
    uint8_t b[4] = {0x12, 0x34, 0x56, 0x78};
    uint8_t ff[4] = {0xff, 0xff, 0xff, 0xff};

    CHECK(pcap_read_u16(b, 1) == 0x1234);
    CHECK(pcap_read_u16(b, 0) == 0x3412);
    CHECK(pcap_read_u32(b, 1) == 0x12345678U);
    CHECK(pcap_read_u32(b, 0) == 0x78563412U);
    // bytes 0xff no topo: pega o erro de deslocar um int com sinal
    CHECK(pcap_read_u32(ff, 1) == 0xffffffffU);
    CHECK(pcap_read_u32(ff, 0) == 0xffffffffU);
}

// os 24 primeiros bytes de samples/http.cap, copiados do xxd
static void test_real_header(void)
{
    printf("test_real_header\n");
    const uint8_t h[24] = {
        0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00
    };
    PcapFileHeader hdr;

    CHECK(pcap_parse_file_header(h, sizeof(h), &hdr) == PCAP_OK);
    CHECK(hdr.big_endian == 0);
    CHECK(hdr.nanoseconds == 0);
    CHECK(hdr.version_major == 2 && hdr.version_minor == 4);
    CHECK(hdr.snaplen == 65535);
    CHECK(hdr.linktype == PCAP_LINKTYPE_ETHERNET);
    CHECK(hdr.fcs_present == 0);
}

// os 4 magics: os mesmos campos tem que sair iguais nas duas ordens
static void test_four_magics(void)
{
    printf("test_four_magics\n");
    for (int be = 0; be <= 1; be++) {
        for (int ns = 0; ns <= 1; ns++) {
            uint8_t h[24];
            PcapFileHeader hdr;
            make_header(h, be, ns, 2, 4, 262144, 276);   // 276 > 255: usa os 2 bytes do linktype

            CHECK(pcap_parse_file_header(h, sizeof(h), &hdr) == PCAP_OK);
            CHECK(hdr.big_endian == be);
            CHECK(hdr.nanoseconds == ns);
            CHECK(hdr.version_major == 2 && hdr.version_minor == 4);
            CHECK(hdr.snaplen == 262144);
            CHECK(hdr.linktype == 276);
        }
    }
}

static void test_short_buffer(void)
{
    printf("test_short_buffer\n");
    uint8_t h[24];
    PcapFileHeader hdr;
    make_header(h, 0, 0, 2, 4, 65535, 1);

    CHECK(pcap_parse_file_header(h, 23, &hdr) == PCAP_ERR_SHORT);
    CHECK(pcap_parse_file_header(h, 0, &hdr) == PCAP_ERR_SHORT);
}

static void test_bad_magic_and_pcapng(void)
{
    printf("test_bad_magic_and_pcapng\n");
    uint8_t h[24];
    PcapFileHeader hdr;

    memset(h, 0, sizeof(h));
    CHECK(pcap_parse_file_header(h, sizeof(h), &hdr) == PCAP_ERR_MAGIC);

    memcpy(h, "GIF8", 4);   // outro tipo de arquivo qualquer
    CHECK(pcap_parse_file_header(h, sizeof(h), &hdr) == PCAP_ERR_MAGIC);

    const uint8_t ng[4] = {0x0a, 0x0d, 0x0d, 0x0a};
    memcpy(h, ng, 4);
    CHECK(pcap_parse_file_header(h, sizeof(h), &hdr) == PCAP_ERR_PCAPNG);
}

static void test_invalid_fields(void)
{
    printf("test_invalid_fields\n");
    uint8_t h[24];
    PcapFileHeader hdr;

    make_header(h, 0, 0, 1, 0, 65535, 1);
    CHECK(pcap_parse_file_header(h, sizeof(h), &hdr) == PCAP_ERR_VERSION);

    make_header(h, 1, 0, 2, 4, 0, 1);
    CHECK(pcap_parse_file_header(h, sizeof(h), &hdr) == PCAP_ERR_SNAPLEN);

    make_header(h, 0, 0, 2, 4, 65535, 1U | (1U << 27));   // bit R
    CHECK(pcap_parse_file_header(h, sizeof(h), &hdr) == PCAP_ERR_RESERVED);

    make_header(h, 1, 0, 2, 4, 65535, 1U | (1U << 16));   // reservado
    CHECK(pcap_parse_file_header(h, sizeof(h), &hdr) == PCAP_ERR_RESERVED);
}

// bit P ligado com FCS len = 2 palavras: cada quadro Ethernet traz 4 bytes de FCS no fim
static void test_fcs_bits(void)
{
    printf("test_fcs_bits\n");
    uint8_t h[24];
    PcapFileHeader hdr;
    uint32_t link = (2U << 28) | (1U << 26) | PCAP_LINKTYPE_ETHERNET;

    make_header(h, 1, 0, 2, 4, 65535, link);
    CHECK(pcap_parse_file_header(h, sizeof(h), &hdr) == PCAP_OK);
    CHECK(hdr.linktype == PCAP_LINKTYPE_ETHERNET);
    CHECK(hdr.fcs_present == 1);
    CHECK(hdr.fcs_len == 4);
}

// monta os 16 bytes do cabecalho de um pacote
static void make_record(uint8_t r[PCAP_RECORD_HEADER_LEN], int big_endian,
                        uint32_t sec, uint32_t frac, uint32_t caplen, uint32_t origlen)
{
    put_u32(r, sec, big_endian);
    put_u32(r + 4, frac, big_endian);
    put_u32(r + 8, caplen, big_endian);
    put_u32(r + 12, origlen, big_endian);
}

// primeiro pacote de samples/http.cap; o tcpdump -tt mostra 1084443427.311224
static void test_real_record(void)
{
    printf("test_real_record\n");
    const uint8_t r[16] = {
        0x23, 0x4b, 0xa3, 0x40, 0xb8, 0xbf, 0x04, 0x00,
        0x3e, 0x00, 0x00, 0x00, 0x3e, 0x00, 0x00, 0x00
    };
    PcapRecordHeader rec;

    CHECK(pcap_parse_record_header(r, sizeof(r), 0, &rec) == PCAP_OK);
    CHECK(rec.ts_sec == 1084443427U);
    CHECK(rec.ts_frac == 311224U);
    CHECK(rec.caplen == 62);
    CHECK(rec.origlen == 62);
}

// 4 valores diferentes: pega troca de offsets entre os campos. caplen < origlen = pacote cortado
static void test_record_both_orders(void)
{
    printf("test_record_both_orders\n");
    for (int be = 0; be <= 1; be++) {
        uint8_t r[16];
        PcapRecordHeader rec;
        make_record(r, be, 1000, 2000, 96, 1514);

        CHECK(pcap_parse_record_header(r, sizeof(r), be, &rec) == PCAP_OK);
        CHECK(rec.ts_sec == 1000 && rec.ts_frac == 2000);
        CHECK(rec.caplen == 96 && rec.origlen == 1514);
    }
}

static void test_record_short(void)
{
    printf("test_record_short\n");
    uint8_t r[16];
    PcapRecordHeader rec;
    make_record(r, 0, 1, 2, 60, 60);

    CHECK(pcap_parse_record_header(r, 15, 0, &rec) == PCAP_ERR_TRUNCATED);
    CHECK(pcap_parse_record_header(r, 0, 0, &rec) == PCAP_ERR_TRUNCATED);
}

// o limite exato passa, um byte a mais nao
static void test_record_caplen_limit(void)
{
    printf("test_record_caplen_limit\n");
    uint8_t r[16];
    PcapRecordHeader rec;

    make_record(r, 0, 1, 2, 0, 0);
    CHECK(pcap_parse_record_header(r, sizeof(r), 0, &rec) == PCAP_OK);
    make_record(r, 0, 1, 2, PCAP_MAX_CAPLEN, PCAP_MAX_CAPLEN);
    CHECK(pcap_parse_record_header(r, sizeof(r), 0, &rec) == PCAP_OK);
    make_record(r, 0, 1, 2, PCAP_MAX_CAPLEN + 1, PCAP_MAX_CAPLEN + 1);
    CHECK(pcap_parse_record_header(r, sizeof(r), 0, &rec) == PCAP_ERR_CAPLEN);
    make_record(r, 0, 1, 2, 0xffffffffU, 0xffffffffU);
    CHECK(pcap_parse_record_header(r, sizeof(r), 0, &rec) == PCAP_ERR_CAPLEN);
}

static uint8_t packet[PCAP_MAX_CAPLEN];   // 256 KB: global para nao ocupar a pilha

/*
cria um arquivo temporario com os len bytes e volta para o inicio, pronto para leitura.
o tmpfile e apagado sozinho no fclose.
*/
static FILE *file_with(const uint8_t *bytes, size_t len)
{
    FILE *fp = tmpfile();
    if (fp == NULL) {
        perror("tmpfile");
        exit(1);
    }
    fwrite(bytes, 1, len, fp);
    rewind(fp);
    return fp;
}

// dois pacotes de tamanho impar: os registros nao sao alinhados, o segundo comeca logo depois
static void test_read_sequence(void)
{
    printf("test_read_sequence\n");
    for (int be = 0; be <= 1; be++) {
        uint8_t f[16 + 3 + 16 + 5];
        PcapRecordHeader rec;
        make_record(f, be, 10, 1, 3, 3);
        memcpy(f + 16, "abc", 3);
        make_record(f + 19, be, 20, 2, 5, 1500);
        memcpy(f + 35, "defgh", 5);

        FILE *fp = file_with(f, sizeof(f));
        CHECK(pcap_read_packet(fp, be, &rec, packet) == PCAP_OK);
        CHECK(rec.ts_sec == 10 && rec.caplen == 3 && memcmp(packet, "abc", 3) == 0);
        CHECK(pcap_read_packet(fp, be, &rec, packet) == PCAP_OK);
        CHECK(rec.ts_sec == 20 && rec.caplen == 5 && memcmp(packet, "defgh", 5) == 0);
        CHECK(rec.origlen == 1500);
        CHECK(pcap_read_packet(fp, be, &rec, packet) == PCAP_EOF);
        CHECK(pcap_read_packet(fp, be, &rec, packet) == PCAP_EOF);
        fclose(fp);
    }
}

/*
corta um registro de 16 + 4 bytes em todos os pontos possiveis.
so existem dois finais normais: 0 bytes (nenhum pacote) e 20 (pacote inteiro).
*/
static void test_read_every_cut(void)
{
    printf("test_read_every_cut\n");
    uint8_t f[20];
    make_record(f, 0, 1, 2, 4, 4);
    memcpy(f + 16, "wxyz", 4);

    for (size_t len = 0; len <= sizeof(f); len++) {
        PcapRecordHeader rec;
        FILE *fp = file_with(f, len);
        int expected = len == 0 ? PCAP_EOF : len == 20 ? PCAP_OK : PCAP_ERR_TRUNCATED;
        CHECK(pcap_read_packet(fp, 0, &rec, packet) == expected);
        fclose(fp);
    }
}

static void test_read_empty_packet(void)
{
    printf("test_read_empty_packet\n");
    uint8_t f[16];
    PcapRecordHeader rec;
    make_record(f, 0, 1, 2, 0, 60);

    FILE *fp = file_with(f, sizeof(f));
    CHECK(pcap_read_packet(fp, 0, &rec, packet) == PCAP_OK);
    CHECK(rec.caplen == 0);
    CHECK(pcap_read_packet(fp, 0, &rec, packet) == PCAP_EOF);
    fclose(fp);
}

// caplen mentiroso: tem que ser recusado sem escrever nada em packet
static void test_read_huge_caplen(void)
{
    printf("test_read_huge_caplen\n");
    uint8_t f[20];
    PcapRecordHeader rec;
    make_record(f, 0, 1, 2, 0xffffffffU, 0xffffffffU);
    memcpy(f + 16, "wxyz", 4);
    memset(packet, 0, 4);

    FILE *fp = file_with(f, sizeof(f));
    CHECK(pcap_read_packet(fp, 0, &rec, packet) == PCAP_ERR_CAPLEN);
    CHECK(packet[0] == 0);
    fclose(fp);
}

// um arquivo aberto so para escrita faz o fread falhar de verdade
static void test_read_io_error(void)
{
    printf("test_read_io_error\n");
    PcapRecordHeader rec;
    FILE *fp = fopen("/dev/null", "wb");
    CHECK(fp != NULL);
    if (fp != NULL) {
        CHECK(pcap_read_packet(fp, 0, &rec, packet) == PCAP_ERR_IO);
        fclose(fp);
    }
}

static void test_messages(void)
{
    printf("test_messages\n");
    for (int code = PCAP_ERR_IO; code <= PCAP_EOF; code++) {
        CHECK(strcmp(pcap_strerror(code), "erro desconhecido") != 0);
    }
    CHECK(strcmp(pcap_linktype_name(1), "Ethernet") == 0);
    CHECK(strcmp(pcap_linktype_name(9999), "desconhecido") == 0);
}

int main(void)
{
    printf("== M1 degrau 1: cabecalho global ==\n");
    test_read_integers();
    test_real_header();
    test_four_magics();
    test_short_buffer();
    test_bad_magic_and_pcapng();
    test_invalid_fields();
    test_fcs_bits();
    test_messages();

    printf("\n== M1 degrau 2: cabecalho de pacote ==\n");
    test_real_record();
    test_record_both_orders();
    test_record_short();
    test_record_caplen_limit();

    printf("\n== M1 degrau 2: leitura em sequencia ==\n");
    test_read_sequence();
    test_read_every_cut();
    test_read_empty_packet();
    test_read_huge_caplen();
    test_read_io_error();

    return check_summary();
}
