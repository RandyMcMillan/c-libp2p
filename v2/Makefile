CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -D_DEFAULT_SOURCE -I include -I ../include -I ../../include -I ../c-protobuf -I ../c-multihash/include -I ../c-multiaddr/include
LDFLAGS =

ifdef HAS_LSQUIC
CFLAGS += -DHAS_LSQUIC -I ../../boringssl/include -I ../../lsquic/include
LDFLAGS += ../../lsquic/build-c-ipfs/src/liblsquic/liblsquic.a \
           ../../boringssl/build-c-ipfs/libcrypto.a ../../boringssl/build-c-ipfs/libssl.a
else
ifeq ($(shell uname -s),Darwin)
CFLAGS += -I /opt/homebrew/opt/openssl/include
LDFLAGS += -L /opt/homebrew/opt/openssl/lib -lssl -lcrypto
else
LDFLAGS += -lssl -lcrypto
endif
endif

LWS_LIB = ../../libwebsockets/build-c-ipfs/lib/libwebsockets.a
ifneq ($(wildcard $(LWS_LIB)),)
HAS_LIBWEBSOCKETS = 1
CFLAGS += -DHAS_LIBWEBSOCKETS -I ../../libwebsockets/build-c-ipfs/include -I ../../libwebsockets/include
LDFLAGS += $(LWS_LIB)
endif

SRCS = src/net/multiaddr.c \
       src/net/mdns.c \
       src/net/tcp_dial.c \
       src/net/ws_dial.c \
       src/net/ws_listen.c \
       src/peer/peerstore.c \
       src/conn/multistream.c \
       src/conn/noise.c \
       src/conn/noise_callbacks.c \
       src/conn/yamux.c \
       src/conn/connection.c \
       src/crypto/verify.c \
       src/crypto/ed25519.c \
       src/identify/identify_v2.c \
       src/identify/identify_v2_ipfs.c \
       src/swarm/swarm.c \
       src/utils/logger.c

ifdef HAS_LSQUIC
SRCS += src/conn/tls.c \
        src/conn/tls_stream.c \
        src/net/quic_dial.c \
        src/net/quic_listen.c
endif

OBJS = $(SRCS:.c=.o)

TEST_SRC = src/test_main.c
TEST_BIN = test_v2

LIB = libp2p_v2.a

.PHONY: all clean test FORCE

STUB_OBJ = src/stub/yamux_stub.o

all: $(LIB) $(STUB_OBJ)

$(LIB): $(OBJS)
	ar rcs $@ $(OBJS)

$(STUB_OBJ): src/stub/yamux_stub.c
	$(CC) $(CFLAGS) -c $< -o $@

$(TEST_BIN): $(LIB) $(TEST_SRC)
	$(CC) $(CFLAGS) -o $@ $(TEST_SRC) $(LIB) ../c-protobuf/protobuf.o ../c-protobuf/varint.o $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

# HAS_LIBWEBSOCKETS is keyed on $(LWS_LIB) existing at parse time. Rebuild
# the ws objects if libwebsockets.a appears (or disappears) after a prior
# build compiled the stubs.
WS_LWS_STAMP = src/net/.ws_lws_flag

$(WS_LWS_STAMP): FORCE
	@printf '%s\n' '$(HAS_LIBWEBSOCKETS)' | cmp -s - $@ 2>/dev/null || printf '%s\n' '$(HAS_LIBWEBSOCKETS)' > $@

src/net/ws_listen.o src/net/ws_dial.o: $(WS_LWS_STAMP)

FORCE:

clean:
	rm -f $(OBJS) $(TEST_BIN) $(LIB) $(STUB_OBJ) $(WS_LWS_STAMP)

test: $(TEST_BIN)
	./$(TEST_BIN)
