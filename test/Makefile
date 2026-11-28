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

# The v2 objects this test links are compiled against BoringSSL when the
# environment sets HAS_LSQUIC (CI builds this way), so the TLS libraries
# must come from the same stack or EVP_AEAD_* references fail to link.
ifdef HAS_LSQUIC
TLS_LIBS = ../../boringssl/build-c-ipfs/libssl.a ../../boringssl/build-c-ipfs/libcrypto.a -lz -lc++
ifeq ($(shell uname -s),Linux)
# The suite pulls the v1 SHA1 implementation (mbedtls tests) which
# collides with BoringSSL's; the archive-link rules tolerate it elsewhere.
TLS_LIBS += -Wl,--allow-multiple-definition
endif
else
TLS_LIBS = -L/opt/homebrew/opt/openssl/lib -lssl -lcrypto
endif
DEPS = crypto/test_base58.h crypto/test_rsa.h test_mbedtls.h test_discovery.h test_relay.h test_yamux_v2_push.h test_yamux_v2_push_noise.h
OBJS = testit.o ../c-protobuf/protobuf.o ../c-protobuf/varint.o \
	../v2/src/conn/yamux.o ../v2/src/conn/multistream.o ../v2/src/conn/noise.o \
	../v2/src/conn/noise_callbacks.o ../v2/src/conn/connection.o ../v2/src/crypto/verify.o \
	../v2/src/net/tcp_dial.o ../v2/src/utils/logger.o \
	../libp2p.a

.DEFAULT_GOAL := testit_libp2p

# Only the suite driver depends on the test headers; the v2 objects must
# not pick up test-header prerequisites (they would rebuild with test
# flags and lose the v2 include order that declares libp2p_v2_logger_info).
testit.o: testit.c $(DEPS)
	$(CC) -c -o $@ $< $(CFLAGS)

%.o: %.c
	$(CC) -c -o $@ $< $(CFLAGS)

testit_libp2p: $(OBJS) $(DEPS)
	$(CC) -o $@ $(OBJS) $(LFLAGS) -lp2p -lm -lmultihash -lmultiaddr -lpthread $(TLS_LIBS)

all_others:
	cd ../crypto; make all;
	cd ../thirdparty; make all;

all: all_others testit_libp2p

clean:
	rm -f *.o
	rm -f testit_libp2p

test: clean testit_libp2p
