CC=clang
CFLAGS=-g -O1 -Wall -Wextra -Iinc
SAN=-fsanitize=fuzzer,address,undefined

PARSEONE=main/parse_one.c

SRC=src/wifi_mgmt_parser.c src/wifi_ie_parser.c
FUZZ=fuzz/fuzz_mgmt.c

all: fuzz_mgmt parse_one

fuzz_mgmt: $(SRC) $(FUZZ) inc/wifi_mgmt_parser.h
	$(CC) $(CFLAGS) $(SAN) $(SRC) $(FUZZ) -o $@

parse_one: $(SRC) $(PARSEONE) inc/wifi_mgmt_parser.h
	$(CC) $(CFLAGS) $(SRC) $(PARSEONE) -o $@

run: fuzz_mgmt
	./fuzz_mgmt seeds/ -runs=0

clean:
	rm -f fuzz_mgmt
