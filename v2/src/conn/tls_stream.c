#ifdef HAS_LSQUIC

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "libp2p/conn/tls.h"
#include "libp2p/utils/debug.h"
#include "libp2p/utils/logger.h"

#define TLS_STREAM_IO_CHUNK 16384

struct TlsStreamCtx {
    SSL *ssl;
    /* Transport end of the BIO pair (bio_ssl is owned by SSL). */
    BIO *bio_transport;
    struct Libp2pV2Stream *underlying;
    int handshaked;
    int eof;
};

static int tls_flush_out(struct TlsStreamCtx *ctx)
{
    unsigned char buf[TLS_STREAM_IO_CHUNK];
    while (BIO_ctrl_pending(ctx->bio_transport) > 0) {
        int n = BIO_read(ctx->bio_transport, buf, sizeof(buf));
        if (n <= 0)
            break;
        int off = 0;
        while (off < n) {
            ssize_t w = ctx->underlying->write(ctx->underlying, buf + off, (size_t)(n - off));
            if (w <= 0)
                return -1;
            off += (int)w;
        }
    }
    return 0;
}

static int tls_feed_in(struct TlsStreamCtx *ctx)
{
    unsigned char buf[TLS_STREAM_IO_CHUNK];
    ssize_t n = ctx->underlying->read(ctx->underlying, buf, sizeof(buf));
    if (n <= 0)
        return -1;
    if (BIO_write(ctx->bio_transport, buf, (int)n) != (int)n)
        return -1;
    return 0;
}

static void tls_log_ssl_error(const char *what, SSL *ssl, int ret)
{
    int err = SSL_get_error(ssl, ret);
    unsigned long e = ERR_get_error();
    libp2p_v2_logger_error("tls", "%s failed (ssl_err=%d openssl=%s)\n",
                           what, err, e ? ERR_reason_error_string(e) : "none");
    DBG_SCOPE("tls", "%s failed (ssl_err=%d ret=%d)\n", what, err, ret);
}

/* Post-handshake checks from the libp2p TLS 1.3 spec:
 * - ALPN must have negotiated "libp2p".
 * - Peer must present exactly ONE (self-signed end-entity) certificate.
 * - Certificate's SignedKey extension authenticates a peer ID (and matches
 *   expected_peer_id when dialing a specific /p2p/<id>). */
static int tls_verify_negotiated_peer(SSL *ssl,
                                      const noise_identity_callbacks_t *callbacks,
                                      const char *expected_peer_id,
                                      char **peer_id_out)
{
    const uint8_t *alpn = NULL;
    unsigned int alpn_len = 0;
    SSL_get0_alpn_selected(ssl, &alpn, &alpn_len);
    if (alpn_len != sizeof("libp2p") - 1 || memcmp(alpn, "libp2p", sizeof("libp2p") - 1) != 0) {
        libp2p_v2_logger_error("tls", "stream handshake ALPN mismatch (len=%u)\n", alpn_len);
        return 0;
    }

    /* BoringSSL TLS 1.3 servers return an empty (non-NULL) stack from
     * SSL_get_peer_cert_chain() after the handshake; when certs are exposed
     * (always on clients), reject anything beyond the single self-signed
     * end-entity cert. The leaf itself is mandatory via
     * SSL_get_peer_certificate below and was already self-signature +
     * SignedKey verified by libp2p_tls_openssl_verify_callback. */
    STACK_OF(X509) *chain = SSL_get_peer_cert_chain(ssl);
    if (chain != NULL && sk_X509_num(chain) > 1) {
        libp2p_v2_logger_error("tls", "stream peer sent %d certificates (expected exactly 1)\n",
                               sk_X509_num(chain));
        return 0;
    }

    char *peer_id = NULL;
    if (!libp2p_tls_peer_id_from_ssl(ssl, callbacks, &peer_id) || !peer_id || !peer_id[0]) {
        free(peer_id);
        libp2p_v2_logger_error("tls", "stream peer certificate has no libp2p peer ID\n");
        return 0;
    }
    if (expected_peer_id && strcmp(peer_id, expected_peer_id) != 0) {
        libp2p_v2_logger_error("tls", "stream peer ID mismatch: expected %s got %s\n",
                               expected_peer_id, peer_id);
        free(peer_id);
        return 0;
    }
    if (peer_id_out)
        *peer_id_out = peer_id;
    else
        free(peer_id);
    return 1;
}

static struct Libp2pV2Stream* tls_stream_handshake(struct Libp2pV2Stream *underlying,
                                                   struct Libp2pTlsIdentity *identity,
                                                   const noise_identity_callbacks_t *callbacks,
                                                   const char *expected_peer_id,
                                                   int is_server,
                                                   char **remote_peer_id_out)
{
    if (!underlying || !identity || !callbacks)
        return NULL;

    SSL_CTX *ssl_ctx = libp2p_tls_identity_ssl_ctx(identity);
    if (!ssl_ctx)
        return NULL;

    struct TlsStreamCtx *ctx = (struct TlsStreamCtx *)calloc(1, sizeof(*ctx));
    if (!ctx)
        return NULL;
    ctx->underlying = underlying;

    ctx->ssl = SSL_new(ssl_ctx);
    if (!ctx->ssl)
        goto fail;
    BIO *bio_ssl = NULL;
    if (BIO_new_bio_pair(&bio_ssl, 0, &ctx->bio_transport, 0) != 1)
        goto fail;
    SSL_set_bio(ctx->ssl, bio_ssl, bio_ssl);

    if (is_server)
        SSL_set_accept_state(ctx->ssl);
    else
        SSL_set_connect_state(ctx->ssl);

    for (;;) {
        int r = SSL_do_handshake(ctx->ssl);
        if (tls_flush_out(ctx) < 0) {
            tls_log_ssl_error("tls handshake flush", ctx->ssl, r);
            goto fail;
        }
        if (r == 1)
            break;
        int err = SSL_get_error(ctx->ssl, r);
        if (err == SSL_ERROR_WANT_READ) {
            if (tls_feed_in(ctx) < 0) {
                tls_log_ssl_error("tls handshake read", ctx->ssl, r);
                goto fail;
            }
        } else if (err != SSL_ERROR_WANT_WRITE) {
            tls_log_ssl_error("tls handshake", ctx->ssl, r);
            goto fail;
        }
    }

    if (!tls_verify_negotiated_peer(ctx->ssl, callbacks, expected_peer_id, remote_peer_id_out))
        goto fail;

    ctx->handshaked = 1;
    ctx->underlying = underlying;

    struct Libp2pV2Stream *stream = (struct Libp2pV2Stream *)calloc(1, sizeof(*stream));
    if (!stream)
        goto fail;
    stream->stream_context = ctx;
    stream->read = libp2p_tls_stream_read;
    stream->write = libp2p_tls_stream_write;
    stream->close = libp2p_tls_stream_close;
    libp2p_v2_logger_info("tls", "stream TLS 1.3 %s handshake complete\n",
                          is_server ? "server" : "client");
    return stream;

fail:
    if (remote_peer_id_out)
        *remote_peer_id_out = NULL;
    if (ctx->ssl)
        SSL_free(ctx->ssl);
    if (ctx->bio_transport)
        BIO_free(ctx->bio_transport);
    free(ctx);
    underlying->close(underlying);
    return NULL;
}

struct Libp2pV2Stream* libp2p_tls_stream_server(struct Libp2pV2Stream *underlying,
                                                struct Libp2pTlsIdentity *identity,
                                                const noise_identity_callbacks_t *callbacks,
                                                char **remote_peer_id_out)
{
    if (remote_peer_id_out)
        *remote_peer_id_out = NULL;
    return tls_stream_handshake(underlying, identity, callbacks, NULL, 1, remote_peer_id_out);
}

struct Libp2pV2Stream* libp2p_tls_stream_client(struct Libp2pV2Stream *underlying,
                                                struct Libp2pTlsIdentity *identity,
                                                const noise_identity_callbacks_t *callbacks,
                                                const char *expected_peer_id)
{
    return tls_stream_handshake(underlying, identity, callbacks, expected_peer_id, 0, NULL);
}

ssize_t libp2p_tls_stream_read(struct Libp2pV2Stream *stream, unsigned char *buf, size_t count)
{
    if (!stream || !stream->stream_context || !buf || count == 0)
        return -1;
    struct TlsStreamCtx *ctx = (struct TlsStreamCtx *)stream->stream_context;
    if (ctx->eof)
        return 0;
    if (count > TLS_STREAM_IO_CHUNK)
        count = TLS_STREAM_IO_CHUNK;

    for (;;) {
        int r = SSL_read(ctx->ssl, buf, (int)count);
        if (r > 0) {
            tls_flush_out(ctx);
            return (ssize_t)r;
        }
        int err = SSL_get_error(ctx->ssl, r);
        if (err == SSL_ERROR_WANT_READ) {
            if (tls_flush_out(ctx) < 0 || tls_feed_in(ctx) < 0) {
                ctx->eof = 1;
                return -1;
            }
            continue;
        }
        if (err == SSL_ERROR_ZERO_RETURN || (err == SSL_ERROR_SYSCALL && r == 0)) {
            ctx->eof = 1;
            return 0;
        }
        ctx->eof = 1;
        tls_log_ssl_error("tls stream read", ctx->ssl, r);
        return -1;
    }
}

ssize_t libp2p_tls_stream_write(struct Libp2pV2Stream *stream, const unsigned char *buf, size_t count)
{
    if (!stream || !stream->stream_context || !buf)
        return -1;
    struct TlsStreamCtx *ctx = (struct TlsStreamCtx *)stream->stream_context;
    size_t off = 0;
    while (off < count) {
        size_t chunk = count - off;
        if (chunk > TLS_STREAM_IO_CHUNK)
            chunk = TLS_STREAM_IO_CHUNK;
        int r = SSL_write(ctx->ssl, buf + off, (int)chunk);
        if (r > 0) {
            if (tls_flush_out(ctx) < 0)
                return -1;
            off += (size_t)r;
            continue;
        }
        int err = SSL_get_error(ctx->ssl, r);
        if (err == SSL_ERROR_WANT_READ) {
            if (tls_feed_in(ctx) < 0)
                return -1;
            continue;
        }
        if (err == SSL_ERROR_WANT_WRITE) {
            if (tls_flush_out(ctx) < 0)
                return -1;
            continue;
        }
        tls_log_ssl_error("tls stream write", ctx->ssl, r);
        return -1;
    }
    return (ssize_t)off;
}

void libp2p_tls_stream_close(struct Libp2pV2Stream *stream)
{
    if (!stream)
        return;
    struct TlsStreamCtx *ctx =
        (struct TlsStreamCtx *)__sync_lock_test_and_set(&stream->stream_context, NULL);
    if (!ctx)
        return;
    if (ctx->handshaked && !ctx->eof) {
        SSL_shutdown(ctx->ssl);
        tls_flush_out(ctx);
    }
    SSL_free(ctx->ssl);
    if (ctx->bio_transport)
        BIO_free(ctx->bio_transport);
    if (ctx->underlying)
        ctx->underlying->close(ctx->underlying);
    free(ctx);
    free(stream);
}

#endif /* HAS_LSQUIC */
