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
# The archives may not exist yet when the test builds (CI builds BoringSSL
# later), so build them on demand.
ifdef HAS_LSQUIC
BSSL_DIR = ../../boringssl/build-c-ipfs
TLS_LIBS = $(BSSL_DIR)/libssl.a $(BSSL_DIR)/libcrypto.a -lz
ifeq ($(shell uname -s),Darwin)
TLS_LIBS += -lc++ -Wl,-multiply_defined,suppress
else
# BoringSSL is built by cmake with the platform compiler; on Linux that
# links against libstdc++'s C++ ABI.
TLS_LIBS += -lstdc++ -Wl,--allow-multiple-definition
endif

# -Wno-stringop-overflow is GCC-only; clang++ rejects it under BoringSSL's
# -Werror, so only pass it when the C++ compiler cmake will use accepts it.
# BoringSSL picks clang-only warnings from the C compiler ID and applies them
# to C++ too, so CC and CXX must be the same family (e.g. CC=clang CXX=clang++).
$(BSSL_DIR)/libssl.a:
	cd ../../boringssl && \
	  BORINGSSL_CXX_FLAGS=""; \
	  if echo 'int x;' | $${CXX:-c++} -x c++ -Werror -Wno-stringop-overflow -fsyntax-only - >/dev/null 2>&1; then \
	      BORINGSSL_CXX_FLAGS="-Wno-stringop-overflow"; \
	  fi; \
	  cmake -B build-c-ipfs -S . -DCMAKE_BUILD_TYPE=Release \
	      -DCMAKE_CXX_FLAGS="$$BORINGSSL_CXX_FLAGS" \
	      && cmake --build build-c-ipfs -j$$(sysctl -n hw.ncpu 2>/dev/null || nproc)

BSSL_REQ = $(BSSL_DIR)/libssl.a
else
TLS_LIBS = -L/opt/homebrew/opt/openssl/lib -lssl -lcrypto
endif
DEPS = crypto/test_base58.h crypto/test_rsa.h test_mbedtls.h test_discovery.h test_relay.h test_yamux_v2_push.h test_yamux_v2_push_noise.h test_dht_provider.h
OBJS = testit.o ../c-protobuf/protobuf.o ../c-protobuf/varint.o \
	../v2/src/conn/yamux.o ../v2/src/conn/multistream.o ../v2/src/conn/noise.o \
	../v2/src/conn/noise_callbacks.o ../v2/src/conn/connection.o ../v2/src/crypto/verify.o ../v2/src/crypto/ed25519.o \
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

testit_libp2p: $(OBJS) $(DEPS) $(BSSL_REQ)
	$(CC) -o $@ $(OBJS) $(LFLAGS) -lp2p -lm -lmultihash -lmultiaddr -lpthread $(TLS_LIBS)

all_others:
	cd ../crypto; make all;
	cd ../thirdparty; make all;

all: all_others testit_libp2p

clean:
	rm -f *.o
	rm -f testit_libp2p

test: clean testit_libp2p
