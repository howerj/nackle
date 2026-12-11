CFLAGS=-std=c99 -D_POSIX_C_SOURCE=1 -Wall -Wextra -pedantic -O2 -DCRYPTO_VERSION="\"0.0.1\""
TARGETS=random decrypt encrypt keypair sign signpair verify hash
EXE=.exe
.PHONY: all test run clean install

all: ${TARGETS}

test: ${TARGETS}

run: ${TARGETS}

random: random.c nackle.o util.o

decrypt: decrypt.c nackle.o util.o

encrypt: encrypt.c nackle.o util.o

keypair: keypair.c nackle.o util.o

sign: sign.c nackle.o util.o

signpair: signpair.c nackle.o util.o

verify: verify.c nackle.o util.o

hash: hash.c nackle.o util.o

install: ${TARGETS}

clean:
	rm -rv *.a *.o *.so *.dll *.exe *.pub *.pri *.sec ${TARGETS}
