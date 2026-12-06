#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <pthread.h>
#include <time.h>

#include "libp2p/utils/logger.h"

/* #49: process-global ring of recent v2 log output — the embedder model
 * (gnostr-pool) has no per-daemon stdout to tail, so the FFI drains this
 * (ipfs_ffi_get_logs) into its own log file. 256KB, drop-oldest. */
#define V2_LOG_RING_CAP (256 * 1024)
static char v2_log_ring[V2_LOG_RING_CAP];
static size_t v2_log_ring_len = 0;
static pthread_mutex_t v2_log_ring_lock = PTHREAD_MUTEX_INITIALIZER;

static void v2_log_ring_append(const char* line, size_t len) {
    if (len == 0 || len >= V2_LOG_RING_CAP)
        return;
    pthread_mutex_lock(&v2_log_ring_lock);
    if (v2_log_ring_len + len > V2_LOG_RING_CAP) {
        size_t drop = v2_log_ring_len + len - V2_LOG_RING_CAP;
        memmove(v2_log_ring, v2_log_ring + drop, v2_log_ring_len - drop);
        v2_log_ring_len -= drop;
    }
    memcpy(v2_log_ring + v2_log_ring_len, line, len);
    v2_log_ring_len += len;
    pthread_mutex_unlock(&v2_log_ring_lock);
}

/* Drain the accumulated output since the last call (malloc'd, caller
 * frees). Empty string when quiet. */
char* libp2p_v2_logger_drain(void) {
    pthread_mutex_lock(&v2_log_ring_lock);
    char* out = (char*)malloc(v2_log_ring_len + 1);
    if (out != NULL) {
        memcpy(out, v2_log_ring, v2_log_ring_len);
        out[v2_log_ring_len] = 0;
        v2_log_ring_len = 0;
    }
    pthread_mutex_unlock(&v2_log_ring_lock);
    return out;
}

static FILE* v2_log_stream = NULL;

void libp2p_v2_logger_set_stream(void* stream) {
    v2_log_stream = (FILE*)stream;
}

static void log_message(const char* level, const char* subsystem, const char* format, va_list args) {
    time_t now = time(NULL);
    struct tm* tm_info = localtime(&now);
    char timestamp[20];
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", tm_info);

    va_list copy;
    va_copy(copy, args);
    FILE* out = v2_log_stream ? v2_log_stream : stdout;
    fprintf(out, "[%s] [%s] [%s]: ", timestamp, level, subsystem);
    vfprintf(out, format, args);
    fprintf(out, "\n");
    fflush(out);

    /* ring copy (truncated at 2KB per line; stdout above stays unbounded) */
    char body[2048];
    vsnprintf(body, sizeof(body), format, copy);
    va_end(copy);
    body[sizeof(body) - 1] = 0;
    char line[2200];
    int ln = snprintf(line, sizeof(line), "[%s] [%s] [%s]: %s\n", timestamp, level, subsystem, body);
    if (ln > 0)
        v2_log_ring_append(line, (size_t)ln < sizeof(line) ? (size_t)ln : sizeof(line) - 1);
}

void libp2p_v2_logger_info(const char* subsystem, const char* format, ...) {
    va_list args;
    va_start(args, format);
    log_message("INFO", subsystem, format, args);
    va_end(args);
}

void libp2p_v2_logger_error(const char* subsystem, const char* format, ...) {
    va_list args;
    va_start(args, format);
    log_message("ERROR", subsystem, format, args);
    va_end(args);
}

void libp2p_v2_logger_debug(const char* subsystem, const char* format, ...) {
    va_list args;
    va_start(args, format);
    log_message("DEBUG", subsystem, format, args);
    va_end(args);
}
