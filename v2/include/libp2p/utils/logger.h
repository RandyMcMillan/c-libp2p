#ifndef LIBP2P_UTILS_LOGGER_H
#define LIBP2P_UTILS_LOGGER_H

void libp2p_v2_logger_info(const char* subsystem, const char* format, ...);
void libp2p_v2_logger_error(const char* subsystem, const char* format, ...);

/* Drain the process-global ring of recent v2 log output (everything since
 * the last call; malloc'd, caller frees; empty string when quiet). #49:
 * the embedder model has no per-daemon stdout to tail. */
char* libp2p_v2_logger_drain(void);
void libp2p_v2_logger_debug(const char* subsystem, const char* format, ...);

#endif /* LIBP2P_UTILS_LOGGER_H */
