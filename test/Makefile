CC = gcc
CFLAGS = $(INCLUDE) -I../v2/include -O0 -std=c11

ifdef DEBUG
CFLAGS += -g3
endif

LFLAGS = -L../ -L../c-multihash -L../c-multiaddr
ifeq ($(shell uname -s),Darwin)
LFLAGS += -Wl,-rpath,@loader_path/..
else
LFLAGS += -Wl,-rpath,'$$ORIGIN/..'
endif
DEPS = crypto/test_base58.h crypto/test_rsa.h test_mbedtls.h
OBJS = testit.o ../c-protobuf/protobuf.o ../c-protobuf/varint.o \
	../v2/src/conn/yamux.o ../v2/src/conn/multistream.o ../v2/src/conn/noise.o \
	../v2/src/conn/noise_callbacks.o ../v2/src/conn/connection.o ../v2/src/crypto/verify.o \
	../v2/src/net/tcp_dial.o ../v2/src/utils/logger.o \
	../libp2p.a

%.o: %.c $(DEPS)
	$(CC) -c -o $@ $< $(CFLAGS)

testit_libp2p: $(OBJS) $(DEPS)
	$(CC) -o $@ $(OBJS) $(LFLAGS) -lp2p -lm -lmultihash -lmultiaddr -lpthread -L/opt/homebrew/opt/openssl/lib -lssl -lcrypto

all_others:
	cd ../crypto; make all;
	cd ../thirdparty; make all;

all: all_others testit_libp2p

clean:
	rm -f *.o
	rm -f testit_libp2p

test: clean testit_libp2p
