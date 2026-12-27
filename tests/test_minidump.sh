#!/bin/sh
#
# Testa o programa minidump inteiro: codigo de saida, stdout e stderr.
# Uso: sh tests/test_minidump.sh ./build/minidump
#
# Os .pcap sao montados aqui, campo por campo, com o printf do shell.
# Ele recebe os bytes em octal: \324 e o byte 0xd4.

prog=$1
cases=0
failures=0

# pasta temporaria, apagada quando o script termina
dir=$(mktemp -d) || exit 1
trap 'rm -rf "$dir"' EXIT

# ---- montagem dos arquivos ----

# cabecalho global de 24 bytes, em little-endian
global_header() {
    printf '\324\303\262\241'                   # magic
    printf '\002\000\004\000'                   # versao 2.4
    printf '\000\000\000\000\000\000\000\000'   # reservados
    printf '\377\377\000\000'                   # snaplen 65535
    printf '\001\000\000\000'                   # linktype 1 (Ethernet)
}

# um pacote: 16 bytes de cabecalho e 15 de dados
packet() {
    printf '\350\003\000\000'                   # ts_sec 1000
    printf '\052\000\000\000'                   # ts_frac 42
    printf '\017\000\000\000'                   # caplen 15
    printf '\017\000\000\000'                   # origlen 15
    printf 'dados do pacote'
}

{ global_header; packet; packet; } > "$dir/completo.pcap"
global_header > "$dir/sem_pacotes.pcap"
printf 'abc' > "$dir/curto.pcap"

# faltam os 6 ultimos bytes do pacote 2
head -c 80 "$dir/completo.pcap" > "$dir/cortado.pcap"

# o pacote 2 diz que tem 0xffffffff bytes
{ global_header; packet; printf '\350\003\000\000\052\000\000\000\377\377\377\377\017\000\000\000'; } > "$dir/caplen_falso.pcap"

# mesmo cabecalho, trocando so o linktype por 105 (Wi-Fi)
{ global_header | head -c 20; printf '\151\000\000\000'; } > "$dir/wifi.pcap"

# ---- funcoes de teste ----

# roda o minidump e guarda o codigo de saida e o que ele escreveu
run() {
    "$prog" "$@" > "$dir/stdout" 2> "$dir/stderr"
    code=$?
}

# o arquivo $1 contem o texto $2? texto vazio quer dizer "nada foi escrito"
has_text() {
    if [ -z "$2" ]; then
        [ ! -s "$1" ]
    else
        grep -qF "$2" "$1"
    fi
}

# confere o ultimo run. argumentos: caso, codigo, texto no stdout, texto no stderr
expect() {
    cases=$((cases + 1))
    if [ "$code" -eq "$2" ] && has_text "$dir/stdout" "$3" && has_text "$dir/stderr" "$4"; then
        echo "$1"
    else
        failures=$((failures + 1))
        echo "  FALHOU $1"
        echo "  esperado: codigo $2, stdout [$3], stderr [$4]"
        echo "  obtido:   codigo $code, stdout e stderr abaixo"
        cat "$dir/stdout" "$dir/stderr"
    fi
}

# ---- casos ----

echo "== minidump: codigos de saida e mensagens =="

run "$dir/completo.pcap"
expect "arquivo completo" 0 "2 pacotes, 30 bytes capturados" ""

run "$dir/sem_pacotes.pcap"
expect "arquivo sem pacotes" 0 "0 pacotes, 0 bytes capturados" ""

# nos dois erros abaixo, o pacote 1 foi lido e precisa continuar no stdout
run "$dir/cortado.pcap"
expect "arquivo cortado" 1 "1 pacotes, 15 bytes capturados" "pacote 2: o arquivo acaba no meio de um pacote"

run "$dir/caplen_falso.pcap"
expect "caplen falso" 1 "1 pacotes, 15 bytes capturados" "pacote 2: tamanho de pacote acima do limite"

run "$dir/curto.pcap"
expect "arquivo com menos de 24 bytes" 1 "" "arquivo menor que o cabecalho de 24 bytes"

run "$dir/wifi.pcap"
expect "linktype diferente de Ethernet" 1 "" "linktype 105 nao suportado"

run "$dir"
expect "pasta no lugar do arquivo" 1 "" "Is a directory"

run "$dir/nao_existe.pcap"
expect "arquivo que nao existe" 1 "" "No such file or directory"

run
expect "sem argumento" 2 "" "uso:"

# toda escrita em /dev/full falha, como em um disco cheio
"$prog" "$dir/completo.pcap" > /dev/full 2> "$dir/stderr"
code=$?
: > "$dir/stdout"   # esvazia o que sobrou do run anterior
expect "disco cheio" 1 "" "falha ao gravar a saida"

echo
echo "$cases casos, $failures falhas"
if [ "$failures" -ne 0 ]; then
    exit 1
fi
