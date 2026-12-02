/**
 * mDNS / DNS-SD local network discovery — see include/libp2p/v2/mdns.h.
 *
 * The DNS encoder writes uncompressed names (legal); the parser handles
 * RFC 1035 compression pointers, which go-libp2p's zeroconf responder uses.
 */
#include "libp2p/v2/mdns.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <time.h>
#include <errno.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <ifaddrs.h>

#include "libp2p/utils/logger.h"
#include <strings.h>

#define MDNS_GROUP "224.0.0.251"
#define MDNS_PORT 5353
/* modern libp2p mDNS (kubo >= 0.30ish): TXT records carry dnsaddr= entries */
#define MDNS_SERVICE "_p2p._udp.local"
/* legacy go-ipfs/js-libp2p service: instance name = peer id, SRV+A addrs */
#define MDNS_SERVICE_LEGACY "_ipfs-discovery._udp.local"
#define MDNS_TTL 120
#define MDNS_QUERY_INTERVAL_SECS 60
#define MDNS_MAX_PACKET 9000

struct libp2p_v2_mdns {
	char peer_id[128];
	uint16_t tcp_port;
	char hostname[64];
	libp2p_v2_mdns_peer_cb cb;
	void* user_data;
	int fd;
	pthread_t thread;
	volatile int running;
	time_t last_query;
	time_t last_response;
};

/* ---------------- DNS encode helpers (uncompressed) -------------------- */

struct mdns_buf {
	unsigned char data[MDNS_MAX_PACKET];
	size_t len;
};

static int mbuf_put(struct mdns_buf* b, const void* p, size_t n) {
	if (b->len + n > sizeof(b->data))
		return 0;
	memcpy(b->data + b->len, p, n);
	b->len += n;
	return 1;
}

static int mbuf_u8(struct mdns_buf* b, unsigned char v) { return mbuf_put(b, &v, 1); }
static int mbuf_u16(struct mdns_buf* b, uint16_t v) {
	unsigned char t[2] = { (unsigned char)(v >> 8), (unsigned char)(v & 0xff) };
	return mbuf_put(b, t, 2);
}
static int mbuf_u32(struct mdns_buf* b, uint32_t v) {
	unsigned char t[4] = { (unsigned char)(v >> 24), (unsigned char)((v >> 16) & 0xff),
		(unsigned char)((v >> 8) & 0xff), (unsigned char)(v & 0xff) };
	return mbuf_put(b, t, 4);
}

/* "a.b.local" -> length-prefixed labels + root */
static int mbuf_name(struct mdns_buf* b, const char* name) {
	const char* p = name;
	while (*p != '\0') {
		const char* dot = strchr(p, '.');
		size_t label = dot != NULL ? (size_t)(dot - p) : strlen(p);
		if (label > 63 || !mbuf_u8(b, (unsigned char)label) || !mbuf_put(b, p, label))
			return 0;
		p += label;
		if (*p == '.')
			p++;
	}
	return mbuf_u8(b, 0);
}

static size_t mdns_build_query(struct mdns_buf* b) {
	b->len = 0;
	mbuf_u16(b, 0);          /* id */
	mbuf_u16(b, 0);          /* flags: standard query */
	mbuf_u16(b, 2);          /* qdcount: modern + legacy service */
	mbuf_u16(b, 0); mbuf_u16(b, 0); mbuf_u16(b, 0);
	mbuf_name(b, MDNS_SERVICE);
	mbuf_u16(b, 12);         /* PTR */
	mbuf_u16(b, 0x0001);     /* IN, multicast response requested */
	mbuf_name(b, MDNS_SERVICE_LEGACY);
	mbuf_u16(b, 12);
	mbuf_u16(b, 0x0001);
	return b->len;
}

/* PTR + SRV + TXT(dnsaddr) + A response, instance = <peer_id>.<service>.
 * The dnsaddr TXT entry is how modern peers learn our multiaddr; the
 * SRV/A pair keeps legacy consumers working. */
static size_t mdns_build_response(struct libp2p_v2_mdns* m, struct mdns_buf* b, uint32_t a_addr_be) {
	char instance[192];
	snprintf(instance, sizeof(instance), "%s.%s", m->peer_id, MDNS_SERVICE);

	b->len = 0;
	mbuf_u16(b, 0);          /* id */
	mbuf_u16(b, 0x8400);     /* QR | AA */
	mbuf_u16(b, 0);          /* qdcount */
	mbuf_u16(b, 4);          /* ancount */
	mbuf_u16(b, 0);          /* nscount */
	mbuf_u16(b, 0);          /* arcount */

	/* PTR: service -> instance */
	mbuf_name(b, MDNS_SERVICE);
	mbuf_u16(b, 12); mbuf_u16(b, 0x0001); mbuf_u32(b, MDNS_TTL);
	size_t ptr_len_at = b->len;
	mbuf_u16(b, 0);
	size_t rdata_start = b->len;
	mbuf_name(b, instance);
	b->data[ptr_len_at] = (unsigned char)((b->len - rdata_start) >> 8);
	b->data[ptr_len_at + 1] = (unsigned char)((b->len - rdata_start) & 0xff);

	/* SRV: instance -> hostname.local : tcp_port */
	mbuf_name(b, instance);
	mbuf_u16(b, 33); mbuf_u16(b, 0x8001); mbuf_u32(b, MDNS_TTL); /* cache-flush bit */
	size_t srv_len_at = b->len;
	mbuf_u16(b, 0);
	rdata_start = b->len;
	mbuf_u16(b, 0);          /* priority */
	mbuf_u16(b, 0);          /* weight */
	mbuf_u16(b, m->tcp_port);
	char target[80];
	snprintf(target, sizeof(target), "%s.local", m->hostname);
	mbuf_name(b, target);
	b->data[srv_len_at] = (unsigned char)((b->len - rdata_start) >> 8);
	b->data[srv_len_at + 1] = (unsigned char)((b->len - rdata_start) & 0xff);

	/* TXT: instance -> "dnsaddr=/ip4/<a>/tcp/<port>/p2p/<peer>" */
	struct in_addr ia;
	ia.s_addr = a_addr_be;
	char dnsaddr[224];
	snprintf(dnsaddr, sizeof(dnsaddr), "dnsaddr=/ip4/%s/tcp/%u/p2p/%s",
		 inet_ntoa(ia), (unsigned)m->tcp_port, m->peer_id);
	mbuf_name(b, instance);
	mbuf_u16(b, 16); mbuf_u16(b, 0x8001); mbuf_u32(b, MDNS_TTL);
	mbuf_u16(b, (uint16_t)(strlen(dnsaddr) + 1));
	mbuf_u8(b, (unsigned char)strlen(dnsaddr));
	mbuf_put(b, dnsaddr, strlen(dnsaddr));

	/* A: hostname.local -> our address */
	mbuf_name(b, target);
	mbuf_u16(b, 1); mbuf_u16(b, 0x8001); mbuf_u32(b, MDNS_TTL);
	mbuf_u16(b, 4);
	mbuf_put(b, &a_addr_be, 4);

	return b->len;
}

/* ---------------- DNS parse helpers (compression-aware) ---------------- */

/* read a full name into out (dotted, no trailing dot), following pointers */
static int mdns_read_name(const unsigned char* p, size_t len, size_t* pos, char* out, size_t out_max) {
	size_t i = *pos;
	size_t o = 0;
	int jumped = 0;
	int hops = 0;
	for (;;) {
		if (i >= len || hops++ > 32)
			return 0;
		unsigned char c = p[i];
		if (c == 0) {
			if (!jumped)
				*pos = i + 1;
			break;
		}
		if ((c & 0xc0) == 0xc0) {
			if (i + 1 >= len)
				return 0;
			size_t ptr = ((size_t)(c & 0x3f) << 8) | p[i + 1];
			if (!jumped)
				*pos = i + 2;
			jumped = 1;
			i = ptr;
			continue;
		}
		if (o + c + 2 > out_max)
			return 0;
		if (o > 0)
			out[o++] = '.';
		memcpy(out + o, p + i + 1, c);
		o += c;
		i += 1 + c;
	}
	out[o] = '\0';
	return 1;
}

static uint16_t mdns_u16(const unsigned char* p) { return (uint16_t)((p[0] << 8) | p[1]); }

/* case-insensitive suffix check for either discovery service */
static int mdns_name_is_service(const char* name) {
	size_t nl = strlen(name);
	size_t sl = strlen(MDNS_SERVICE);
	if (nl >= sl && strcasecmp(name + nl - sl, MDNS_SERVICE) == 0)
		return 1;
	sl = strlen(MDNS_SERVICE_LEGACY);
	return nl >= sl && strcasecmp(name + nl - sl, MDNS_SERVICE_LEGACY) == 0;
}

/* extract instance (peer id) from "<peer>._ipfs-discovery._udp.local" */
static int mdns_instance_peer(const char* name, char* out, size_t out_max) {
	const char* suffix = strstr(name, "._ipfs-discovery._udp");
	if (suffix == NULL || suffix == name)
		return 0;
	size_t n = (size_t)(suffix - name);
	/* instance labels cannot contain dots at this layer */
	if (memchr(name, '.', n) != NULL || n >= out_max)
		return 0;
	memcpy(out, name, n);
	out[n] = '\0';
	return 1;
}

/* first non-loopback, non-point-to-point IPv4 address (VPN tunnels like
 * utun are point-to-point and don't accept inbound TCP); network order */
static uint32_t mdns_pick_interface_addr(const struct sockaddr_in* peer) {
	struct ifaddrs* ifas = NULL;
	uint32_t fallback = 0;
	if (getifaddrs(&ifas) == 0) {
		for (struct ifaddrs* ifa = ifas; ifa != NULL; ifa = ifa->ifa_next) {
			if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != AF_INET)
				continue;
			if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_POINTOPOINT))
				continue;
			uint32_t addr = ((struct sockaddr_in*)ifa->ifa_addr)->sin_addr.s_addr;
			if ((ntohl(addr) >> 24) == 127)
				continue;
			/* prefer the interface sharing the peer's /24 when we know it */
			if (peer != NULL && fallback != 0) { /* keep scanning for a subnet match below */ }
			if (fallback == 0)
				fallback = addr;
			if (peer != NULL) {
				uint32_t pa = ntohl(peer->sin_addr.s_addr);
				uint32_t la = ntohl(addr);
				if ((pa >> 24) == (la >> 24))
					break; /* close enough: same /8 keeps VPNs out on LANs */
			}
		}
		freeifaddrs(ifas);
	}
	if (fallback == 0)
		fallback = htonl(INADDR_LOOPBACK);
	return fallback;
}

static int mdns_send_group(struct libp2p_v2_mdns* m, const void* data, size_t len);
static int mdns_socket_open(uint32_t* out_if_addr);

/* ---------------- discovery handling ----------------------------------- */

struct mdns_seen {
	char peer[128];
	uint16_t port;
	uint32_t a_records[8]; /* network byte order */
	size_t a_count;
	/* modern format: full multiaddrs from TXT dnsaddr= entries (each
	 * carries its own /p2p/<peer-id>) */
	char dnsaddrs[8][224];
	size_t dns_count;
};

static void mdns_emit(struct libp2p_v2_mdns* m, struct mdns_seen* seen) {
	/* modern: one callback per dnsaddr entry (peer id from the addr) */
	for (size_t i = 0; i < seen->dns_count; i++) {
		const char* addr = seen->dnsaddrs[i];
		const char* p2p = strstr(addr, "/p2p/");
		if (p2p == NULL || p2p[5] == '\0')
			continue;
		const char* peer = p2p + 5;
		if (strcmp(peer, m->peer_id) == 0)
			continue; /* ourselves */
		const char* addrs[1] = { addr };
		if (m->cb != NULL)
			m->cb(peer, addrs, 1, m->user_data);
	}
	if (seen->peer[0] == '\0' || seen->port == 0 || seen->a_count == 0)
		return;
	if (strcmp(seen->peer, m->peer_id) == 0)
		return; /* ourselves */
	char addr_bufs[8][128];
	const char* addrs[8];
	size_t n = 0;
	for (size_t i = 0; i < seen->a_count && n < 8; i++) {
		struct in_addr a;
		a.s_addr = seen->a_records[i];
		snprintf(addr_bufs[n], sizeof(addr_bufs[n]), "/ip4/%s/tcp/%u/p2p/%s",
			 inet_ntoa(a), (unsigned)seen->port, seen->peer);
		addrs[n] = addr_bufs[n];
		n++;
	}
	if (n > 0 && m->cb != NULL)
		m->cb(seen->peer, addrs, n, m->user_data);
}

static void mdns_handle_packet(struct libp2p_v2_mdns* m, const unsigned char* p, size_t len,
		const struct sockaddr_in* from) {
	if (len < 12)
		return;
	uint16_t flags = mdns_u16(p + 2);
	libp2p_v2_logger_debug("mdns", "pkt len=%zu flags=%04x qd=%u an=%u ar=%u\n", len, flags,
		mdns_u16(p + 4), mdns_u16(p + 6), mdns_u16(p + 10));
	uint16_t qd = mdns_u16(p + 4);
	uint16_t an = mdns_u16(p + 6);
	uint16_t ns = mdns_u16(p + 8);
	uint16_t ar = mdns_u16(p + 10);
	int is_response = (flags & 0x8000) != 0;
	size_t pos = 12;

	int wants_us = 0;
	for (uint16_t i = 0; i < qd; i++) {
		char qname[256];
		if (!mdns_read_name(p, len, &pos, qname, sizeof(qname)))
			return;
		if (pos + 4 > len)
			return;
		uint16_t qtype = mdns_u16(p + pos);
		pos += 4;
		if (!is_response && (qtype == 12 || qtype == 255) && mdns_name_is_service(qname))
			wants_us = 1;
	}

	/* one instance per packet is assumed (kubo/zeroconf send one); A
	 * records are not matched to SRV targets across instances */
	struct mdns_seen seen;
	memset(&seen, 0, sizeof(seen));
	size_t total = (size_t)an + ns + ar;
	for (size_t i = 0; i < total; i++) {
		char rname[256];
		if (!mdns_read_name(p, len, &pos, rname, sizeof(rname)))
			return;
		if (pos + 10 > len)
			return;
		uint16_t rtype = mdns_u16(p + pos);
		uint16_t rdlen = mdns_u16(p + pos + 8);
		pos += 10;
		if (pos + rdlen > len)
			return;
		if (rtype == 12 && mdns_name_is_service(rname)) { /* PTR */
			char target[256];
			size_t rpos = pos;
			if (mdns_read_name(p, len, &rpos, target, sizeof(target)))
				mdns_instance_peer(target, seen.peer, sizeof(seen.peer));
		} else if (rtype == 33) { /* SRV */
			char target[256];
			if (mdns_instance_peer(rname, seen.peer, sizeof(seen.peer)) && rdlen >= 6) {
				seen.port = mdns_u16(p + pos + 4);
				size_t rpos = pos + 6;
				mdns_read_name(p, len, &rpos, target, sizeof(target)); /* target unused: A records keyed by name */
			}
		} else if (rtype == 16) { /* TXT: length-prefixed k=v strings */
			size_t tpos = pos;
			while (tpos < pos + rdlen) {
				unsigned char slen = p[tpos];
				tpos++;
				if (tpos + slen > pos + rdlen)
					break;
				if (slen > 9 && memcmp(p + tpos, "dnsaddr=", 8) == 0 && seen.dns_count < 8) {
					size_t vlen = slen - 8;
					if (vlen >= sizeof(seen.dnsaddrs[0]))
						vlen = sizeof(seen.dnsaddrs[0]) - 1;
					memcpy(seen.dnsaddrs[seen.dns_count], p + tpos + 8, vlen);
					seen.dnsaddrs[seen.dns_count][vlen] = '\0';
					seen.dns_count++;
				}
				tpos += slen;
			}
		} else if (rtype == 1 && rdlen == 4) { /* A */
			/* keep network byte order — s_addr consumes it raw */
			if (seen.a_count < 8)
				memcpy(&seen.a_records[seen.a_count++], p + pos, 4);
		}
		pos += rdlen;
	}

	libp2p_v2_logger_debug("mdns", "parsed: is_resp=%d peer='%s' port=%u a_count=%zu\n",
		is_response, seen.peer, (unsigned)seen.port, seen.a_count);
	if (is_response && (seen.peer[0] != '\0' || seen.dns_count > 0)) {
		/* responses over loopback/multicast sometimes omit A records on
		 * repeat announcements; fall back to the source address */
		if (seen.a_count == 0)
			seen.a_records[seen.a_count++] = from->sin_addr.s_addr;
		mdns_emit(m, &seen);
	}

	if (wants_us) {
		time_t now = time(NULL);
		if (now - m->last_response >= 1) { /* RFC 6762 rate limit */
			m->last_response = now;
			struct mdns_buf resp;
			uint32_t a_addr = mdns_pick_interface_addr(from);
			size_t rlen = mdns_build_response(m, &resp, a_addr);
			mdns_send_group(m, resp.data, rlen);
		}
	}
}

/* ---------------- service thread ---------------------------------------- */

/* sendto the multicast group; a UDP pcb caches its route, so after a
 * Wi-Fi flap/roam every send fails EHOSTUNREACH on a socket that worked at
 * bind time (observed on an idle MacBook: fresh sockets fine, the daemon's
 * socket permanently broken). Re-pinning IP_MULTICAST_IF forces the route
 * to be re-evaluated — retry once on failure. */
static int mdns_send_group(struct libp2p_v2_mdns* m, const void* data, size_t len) {
	struct sockaddr_in dest;
	memset(&dest, 0, sizeof(dest));
	dest.sin_family = AF_INET;
	dest.sin_port = htons(MDNS_PORT);
	inet_pton(AF_INET, MDNS_GROUP, &dest.sin_addr);
	if (sendto(m->fd, data, len, 0, (struct sockaddr*)&dest, sizeof(dest)) >= 0)
		return 1;
	/* the pcb's cached route is dead (Wi-Fi flap/roam on an idle host) —
	 * re-pinning does not clear it; only a fresh socket routes again.
	 * Runs on the mDNS thread only, so reopening m->fd is race-free. */
	libp2p_v2_logger_info("mdns", "send failed (%s) — reopening multicast socket\n", strerror(errno));
	int fd = mdns_socket_open(NULL);
	if (fd < 0)
		return 0;
	close(m->fd);
	m->fd = fd;
	if (sendto(m->fd, data, len, 0, (struct sockaddr*)&dest, sizeof(dest)) >= 0)
		return 1;
	libp2p_v2_logger_error("mdns", "retry send failed: %s (fd %d)\n", strerror(errno), m->fd);
	return 0;
}

static void mdns_send_query(struct libp2p_v2_mdns* m) {
	struct mdns_buf q;
	mdns_build_query(&q);
	if (!mdns_send_group(m, q.data, q.len))
		libp2p_v2_logger_error("mdns", "query send failed: %s\n", strerror(errno));
	m->last_query = time(NULL);
}

static void* mdns_thread(void* arg) {
	struct libp2p_v2_mdns* m = (struct libp2p_v2_mdns*)arg;
	/* startup probe schedule: peers that bind moments after us must still
	 * be found without waiting a full interval */
	static const int startup_delays[] = { 0, 1, 3, 9, 30 };
	size_t startup_idx = 0;
	time_t started = time(NULL);
	mdns_send_query(m);
	startup_idx = 1;
	while (m->running) {
		struct pollfd pfd = { m->fd, POLLIN, 0 };
		int pr = poll(&pfd, 1, 250);
		if (pr > 0 && (pfd.revents & POLLIN)) {
			unsigned char buf[MDNS_MAX_PACKET];
			struct sockaddr_in from;
			socklen_t flen = sizeof(from);
			ssize_t n = recvfrom(m->fd, buf, sizeof(buf), 0, (struct sockaddr*)&from, &flen);
			if (n > 0)
				mdns_handle_packet(m, buf, (size_t)n, &from);
		}
		if (!m->running)
			break;
		time_t now = time(NULL);
		if (startup_idx < sizeof(startup_delays) / sizeof(startup_delays[0])) {
			if (now - started >= startup_delays[startup_idx]) {
				mdns_send_query(m);
				startup_idx++;
			}
		} else if (now - m->last_query >= MDNS_QUERY_INTERVAL_SECS) {
			mdns_send_query(m);
		}
	}
	return NULL;
}

libp2p_v2_mdns_t* libp2p_v2_mdns_new(const char* our_peer_id, uint16_t tcp_port,
				     libp2p_v2_mdns_peer_cb cb, void* user_data) {
	if (our_peer_id == NULL || our_peer_id[0] == '\0' || tcp_port == 0)
		return NULL;
	libp2p_v2_mdns_t* m = (libp2p_v2_mdns_t*)calloc(1, sizeof(libp2p_v2_mdns_t));
	if (m == NULL)
		return NULL;
	snprintf(m->peer_id, sizeof(m->peer_id), "%s", our_peer_id);
	m->tcp_port = tcp_port;
	m->cb = cb;
	m->user_data = user_data;
	m->fd = -1;
	if (gethostname(m->hostname, sizeof(m->hostname) - 1) != 0 || m->hostname[0] == '\0')
		snprintf(m->hostname, sizeof(m->hostname), "c-ipfs");
	/* strip any domain part: the SRV target is <host>.local */
	char* dot = strchr(m->hostname, '.');
	if (dot != NULL)
		*dot = '\0';
	return m;
}

/* (re)open the multicast socket: bind 5353, join the group on a real LAN
 * interface, pin sends to it. Called at start and by the send-failure
 * recovery — a UDP pcb whose cached route died (Wi-Fi flap on an idle
 * host) never recovers via setsockopt; only a fresh socket routes again. */
static int mdns_socket_open(uint32_t* out_if_addr) {
	int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (fd < 0)
		return -1;
	int reuse = 1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#ifdef SO_REUSEPORT
	setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse));
#endif
	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons(MDNS_PORT);
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
		libp2p_v2_logger_error("mdns", "bind :5353 failed: %s\n", strerror(errno));
		close(fd);
		return -1;
	}
	/* pin multicast to a real LAN interface: hosts whose default multicast
	 * route points at a VPN/utun otherwise fail sends with "no route to
	 * host" and join the group on the wrong interface */
	uint32_t if_addr = mdns_pick_interface_addr(NULL);
	struct ip_mreq mreq;
	memset(&mreq, 0, sizeof(mreq));
	inet_pton(AF_INET, MDNS_GROUP, &mreq.imr_multiaddr);
	mreq.imr_interface.s_addr = if_addr;
	if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
		libp2p_v2_logger_error("mdns", "multicast join failed: %s\n", strerror(errno));
		close(fd);
		return -1;
	}
	struct in_addr mcast_if;
	mcast_if.s_addr = if_addr;
	if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &mcast_if, sizeof(mcast_if)) < 0)
		libp2p_v2_logger_error("mdns", "IP_MULTICAST_IF(%s) failed: %s\n", inet_ntoa(mcast_if), strerror(errno));
	{
		struct in_addr chk;
		socklen_t cl = sizeof(chk);
		if (getsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &chk, &cl) == 0)
			libp2p_v2_logger_info("mdns", "multicast IF readback: %s (fd %d)\n", inet_ntoa(chk), fd);
	}
	/* mDNS wants TTL 255; some responders discard lower */
	unsigned char mcast_ttl = 255;
	setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &mcast_ttl, sizeof(mcast_ttl));
	int loop = 1;
	setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));
	if (out_if_addr != NULL)
		*out_if_addr = if_addr;
	return fd;
}

int libp2p_v2_mdns_start(libp2p_v2_mdns_t* m) {
	if (m == NULL || m->fd >= 0)
		return 0;
	uint32_t if_addr = 0;
	int fd = mdns_socket_open(&if_addr);
	if (fd < 0)
		return 0;

	m->fd = fd;
	m->running = 1;
	m->last_query = 0;
	m->last_response = 0;
	if (pthread_create(&m->thread, NULL, mdns_thread, m) != 0) {
		m->running = 0;
		close(fd);
		m->fd = -1;
		return 0;
	}
	{
		struct in_addr picked;
		picked.s_addr = if_addr;
		libp2p_v2_logger_info("mdns", "mDNS discovery active for %s (tcp %u, multicast via %s)\n",
			m->peer_id, (unsigned)m->tcp_port, inet_ntoa(picked));
	}
	return 1;
}

void libp2p_v2_mdns_stop(libp2p_v2_mdns_t* m) {
	if (m == NULL || !m->running)
		return;
	m->running = 0;
	pthread_join(m->thread, NULL);
	if (m->fd >= 0) {
		close(m->fd);
		m->fd = -1;
	}
}

void libp2p_v2_mdns_free(libp2p_v2_mdns_t* m) {
	if (m == NULL)
		return;
	libp2p_v2_mdns_stop(m);
	free(m);
}
