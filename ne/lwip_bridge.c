#include "lwip_bridge.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/ip4_frag.h"
#include "lwip/ip6.h"
#include "lwip/ip6_frag.h"
#include "lwip/nd6.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/tcp.h"

/* Hash table for conn_id -> bridge_conn lookup (O(1) average, single-threaded). */
#define BRIDGE_BUCKETS 1024

typedef struct bridge_conn {
    uint64_t id;
    struct tcp_pcb *pcb;
    struct bridge_conn *next;
} bridge_conn_t;

static int g_lwip_inited_once = 0;
static int g_running = 0;
static uint16_t g_mtu = 4064;
static struct netif g_netif;
static struct tcp_pcb *g_listen_pcb = NULL;
static uint64_t g_next_conn_id = 1;
static _Atomic uint32_t g_active_conns = 0;
static uint32_t g_tick_count = 0;

static bridge_conn_t *g_buckets[BRIDGE_BUCKETS];

static lwip_bridge_output_cb g_on_output = NULL;
static lwip_bridge_accept_cb g_on_accept = NULL;
static lwip_bridge_recv_cb g_on_recv = NULL;
static lwip_bridge_sent_cb g_on_sent = NULL;
static lwip_bridge_err_cb g_on_err = NULL;
static void *g_ctx = NULL;

static inline size_t bucket_index(uint64_t id) {
    return (size_t)(id & (BRIDGE_BUCKETS - 1));
}

static bridge_conn_t *conn_find(uint64_t id) {
    bridge_conn_t *c = g_buckets[bucket_index(id)];
    while (c) {
        if (c->id == id) return c;
        c = c->next;
    }
    return NULL;
}

static void conn_insert(bridge_conn_t *c) {
    size_t idx = bucket_index(c->id);
    c->next = g_buckets[idx];
    g_buckets[idx] = c;
    atomic_fetch_add_explicit(&g_active_conns, 1, memory_order_relaxed);
}

static void conn_remove_and_free(bridge_conn_t *target) {
    if (!target) return;
    size_t idx = bucket_index(target->id);
    bridge_conn_t **pp = &g_buckets[idx];
    while (*pp) {
        if (*pp == target) {
            *pp = target->next;
            uint32_t cur = atomic_load_explicit(&g_active_conns, memory_order_relaxed);
            while (cur > 0 && !atomic_compare_exchange_weak_explicit(
                    &g_active_conns, &cur, cur - 1,
                    memory_order_relaxed, memory_order_relaxed)) {}
            free(target);
            return;
        }
        pp = &(*pp)->next;
    }
}

static err_t bridge_output_pbuf(struct pbuf *p) {
    if (!g_running || !g_on_output || !p || p->tot_len == 0) {
        return ERR_OK;
    }
    if (p->next == NULL) {
        g_on_output((const uint8_t *)p->payload, (size_t)p->len, g_ctx);
        return ERR_OK;
    }
    uint8_t stack_buf[4096];
    uint8_t *buf = stack_buf;
    size_t total = (size_t)p->tot_len;
    if (total > sizeof(stack_buf)) {
        buf = (uint8_t *)malloc(total);
        if (!buf) return ERR_MEM;
    }
    pbuf_copy_partial(p, buf, (u16_t)total, 0);
    g_on_output(buf, total, g_ctx);
    if (buf != stack_buf) free(buf);
    return ERR_OK;
}

static err_t bridge_netif_output_v4(struct netif *netif, struct pbuf *p, const ip4_addr_t *ipaddr) {
    (void)netif;
    (void)ipaddr;
    return bridge_output_pbuf(p);
}

#if LWIP_IPV6
static err_t bridge_netif_output_v6(struct netif *netif, struct pbuf *p, const ip6_addr_t *ipaddr) {
    (void)netif;
    (void)ipaddr;
    return bridge_output_pbuf(p);
}
#endif

static err_t bridge_netif_init(struct netif *netif) {
    netif->name[0] = 'f';
    netif->name[1] = 'l';
    netif->mtu = g_mtu;
    netif->flags = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP | NETIF_FLAG_PRETEND_TCP;
    netif->output = bridge_netif_output_v4;
#if LWIP_IPV6
    netif->output_ip6 = bridge_netif_output_v6;
#endif
    return ERR_OK;
}

static err_t on_tcp_recv(void *arg, struct tcp_pcb *tpcb, struct pbuf *p, err_t err) {
    (void)tpcb;
    bridge_conn_t *c = (bridge_conn_t *)arg;
    if (!c) {
        if (p) pbuf_free(p);
        return ERR_OK;
    }
    if (err != ERR_OK) {
        if (p) pbuf_free(p);
        return err;
    }
    if (p == NULL) {
        /* Peer sent FIN (EOF). Upper layer drives half-close / close. */
        if (g_on_recv) {
            g_on_recv(c->id, NULL, 0, 1, g_ctx);
        }
        return ERR_OK;
    }
    size_t total = (size_t)p->tot_len;
    if (g_on_recv && total > 0) {
        if (p->next == NULL) {
            g_on_recv(c->id, (const uint8_t *)p->payload, total, 0, g_ctx);
        } else {
            uint8_t stack_buf[8192];
            uint8_t *buf = stack_buf;
            if (total > sizeof(stack_buf)) {
                buf = (uint8_t *)malloc(total);
                if (!buf) {
                    /* Return ERR_MEM without freeing p so lwIP retries delivery later. */
                    return ERR_MEM;
                }
            }
            pbuf_copy_partial(p, buf, (u16_t)total, 0);
            g_on_recv(c->id, buf, total, 0, g_ctx);
            if (buf != stack_buf) free(buf);
        }
    }
    /* Note: tcp_recved() is NOT called here — upper layer calls lwip_bridge_recved()
       after consuming the buffered bytes so TCP receive window applies backpressure. */
    pbuf_free(p);
    return ERR_OK;
}

static err_t on_tcp_sent(void *arg, struct tcp_pcb *tpcb, u16_t len) {
    (void)tpcb;
    bridge_conn_t *c = (bridge_conn_t *)arg;
    if (!c) return ERR_OK;
    if (g_on_sent) {
        g_on_sent(c->id, len, g_ctx);
    }
    return ERR_OK;
}

static err_t on_tcp_poll(void *arg, struct tcp_pcb *tpcb) {
    (void)tpcb;
    bridge_conn_t *c = (bridge_conn_t *)arg;
    if (!c) return ERR_OK;
    /* Retry sends stalled on transient ERR_MEM when no unacked segments are in flight. */
    if (g_on_sent) {
        g_on_sent(c->id, 0, g_ctx);
    }
    return ERR_OK;
}

static void on_tcp_err(void *arg, err_t err) {
    bridge_conn_t *c = (bridge_conn_t *)arg;
    if (!c) return;
    uint64_t cid = c->id;
    c->pcb = NULL; /* lwIP already freed the pcb before calling err callback */
    conn_remove_and_free(c);
    if (g_on_err) {
        g_on_err(cid, (int)err, g_ctx);
    }
}

static void format_ip_addr(const ip_addr_t *addr, char *buf, size_t buf_len, int *is_v6) {
#if LWIP_IPV6
    if (IP_IS_V6_VAL(*addr)) {
        *is_v6 = 1;
        if (ip6addr_ntoa_r(ip_2_ip6(addr), buf, (int)buf_len) == NULL) {
            snprintf(buf, buf_len, "::");
        }
        return;
    }
#endif
    *is_v6 = 0;
    if (ip4addr_ntoa_r(ip_2_ip4(addr), buf, (int)buf_len) == NULL) {
        snprintf(buf, buf_len, "0.0.0.0");
    }
}

static err_t on_tcp_accept(void *arg, struct tcp_pcb *newpcb, err_t err) {
    (void)arg;
    if (err != ERR_OK || !newpcb) {
        return ERR_VAL;
    }
    if (!g_running) {
        tcp_abort(newpcb);
        return ERR_ABRT;
    }

    bridge_conn_t *c = (bridge_conn_t *)calloc(1, sizeof(bridge_conn_t));
    if (!c) {
        tcp_abort(newpcb);
        return ERR_ABRT;
    }
    c->id = g_next_conn_id++;
    c->pcb = newpcb;
    conn_insert(c);

    tcp_arg(newpcb, c);
    tcp_recv(newpcb, on_tcp_recv);
    tcp_sent(newpcb, on_tcp_sent);
    tcp_poll(newpcb, on_tcp_poll, 2);
    tcp_err(newpcb, on_tcp_err);
    tcp_nagle_disable(newpcb);

    if (g_on_accept) {
        char src_ip[IPADDR_STRLEN_MAX];
        char dst_ip[IPADDR_STRLEN_MAX];
        int src_v6 = 0;
        int dst_v6 = 0;
        /* In lwIP transparent accept: remote = client (app) source, local = destination target. */
        format_ip_addr(&newpcb->remote_ip, src_ip, sizeof(src_ip), &src_v6);
        format_ip_addr(&newpcb->local_ip, dst_ip, sizeof(dst_ip), &dst_v6);
        g_on_accept(c->id, src_ip, newpcb->remote_port,
                    dst_ip, newpcb->local_port,
                    (src_v6 || dst_v6) ? 1 : 0, g_ctx);
    }
    return ERR_OK;
}

int lwip_bridge_init(uint16_t mtu,
                     lwip_bridge_output_cb on_output,
                     lwip_bridge_accept_cb on_accept,
                     lwip_bridge_recv_cb on_recv,
                     lwip_bridge_sent_cb on_sent,
                     lwip_bridge_err_cb on_err,
                     void *ctx) {
    if (g_running) {
        lwip_bridge_shutdown();
    }

    g_mtu = mtu >= 576 ? mtu : 1500;
    g_on_output = on_output;
    g_on_accept = on_accept;
    g_on_recv = on_recv;
    g_on_sent = on_sent;
    g_on_err = on_err;
    g_ctx = ctx;
    g_tick_count = 0;
    memset(g_buckets, 0, sizeof(g_buckets));
    atomic_store_explicit(&g_active_conns, 0, memory_order_relaxed);

    if (!g_lwip_inited_once) {
        lwip_init();
        g_lwip_inited_once = 1;
    }

    memset(&g_netif, 0, sizeof(g_netif));
    ip4_addr_t ip4, mask4, gw4;
    IP4_ADDR(&ip4, 198, 19, 0, 1);
    IP4_ADDR(&mask4, 255, 255, 255, 0);
    IP4_ADDR(&gw4, 198, 19, 0, 1);

    if (!netif_add(&g_netif, &ip4, &mask4, &gw4, NULL, bridge_netif_init, ip_input)) {
        return -1;
    }
#if LWIP_IPV6
    ip6_addr_t ip6;
    IP6_ADDR(&ip6, PP_HTONL(0xfc000000UL), 0, 0, PP_HTONL(1));
    netif_ip6_addr_set(&g_netif, 0, &ip6);
    netif_ip6_addr_set_state(&g_netif, 0, IP6_ADDR_PREFERRED);
#endif
    netif_set_default(&g_netif);
    netif_set_up(&g_netif);
    netif_set_link_up(&g_netif);
    netif_set_flags(&g_netif, NETIF_FLAG_PRETEND_TCP);

    struct tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_ANY);
    if (!pcb) {
        netif_remove(&g_netif);
        return -2;
    }
    tcp_bind_netif(pcb, &g_netif);
    if (tcp_bind(pcb, NULL, 0) != ERR_OK) {
        tcp_close(pcb);
        netif_remove(&g_netif);
        return -3;
    }
    g_listen_pcb = tcp_listen_with_backlog(pcb, TCP_DEFAULT_LISTEN_BACKLOG);
    if (!g_listen_pcb) {
        tcp_close(pcb);
        netif_remove(&g_netif);
        return -4;
    }
    tcp_accept(g_listen_pcb, on_tcp_accept);

    g_running = 1;
    return 0;
}

void lwip_bridge_shutdown(void) {
    if (!g_running) return;
    g_running = 0;

    for (size_t i = 0; i < BRIDGE_BUCKETS; i++) {
        bridge_conn_t *c = g_buckets[i];
        g_buckets[i] = NULL;
        while (c) {
            bridge_conn_t *next = c->next;
            struct tcp_pcb *pcb = c->pcb;
            c->pcb = NULL;
            if (pcb) {
                tcp_arg(pcb, NULL);
                tcp_recv(pcb, NULL);
                tcp_sent(pcb, NULL);
                tcp_poll(pcb, NULL, 0);
                tcp_err(pcb, NULL);
                tcp_abort(pcb);
            }
            free(c);
            c = next;
        }
    }
    atomic_store_explicit(&g_active_conns, 0, memory_order_relaxed);

    if (g_listen_pcb) {
        tcp_accept(g_listen_pcb, NULL);
        tcp_close(g_listen_pcb);
        g_listen_pcb = NULL;
    }
    netif_set_down(&g_netif);
    netif_remove(&g_netif);

    g_on_output = NULL;
    g_on_accept = NULL;
    g_on_recv = NULL;
    g_on_sent = NULL;
    g_on_err = NULL;
    g_ctx = NULL;
}

int lwip_bridge_input(const uint8_t *pkt, size_t len) {
    if (!g_running || !pkt || len < 20 || len > 65535) {
        return -1;
    }
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_POOL);
    if (!p) {
        return -2;
    }
    if (pbuf_take(p, pkt, (u16_t)len) != ERR_OK) {
        pbuf_free(p);
        return -3;
    }
    err_t rc = g_netif.input(p, &g_netif);
    if (rc != ERR_OK) {
        pbuf_free(p);
        return -4;
    }
    return 0;
}

void lwip_bridge_timer_tick(void) {
    if (!g_running) return;
    tcp_tmr();
    g_tick_count++;
    if ((g_tick_count & 3U) == 0U) {
        /* 1 second interval */
        ip_reass_tmr();
#if LWIP_IPV6
        nd6_tmr();
        ip6_reass_tmr();
#endif
    }
}

int lwip_bridge_write(uint64_t conn_id,
                      const uint8_t *data, size_t len,
                      size_t *written_out) {
    if (written_out) *written_out = 0;
    if (!g_running) return -1;
    bridge_conn_t *c = conn_find(conn_id);
    if (!c || !c->pcb) return -1;
    if (len == 0) return 0;

    tcpwnd_size_t avail = tcp_sndbuf(c->pcb);
    if (avail == 0) {
        (void)tcp_output(c->pcb);
        return 0;
    }
    size_t cap = (avail > 65535U) ? 65535U : (size_t)avail;
    u16_t chunk = (len < cap) ? (u16_t)len : (u16_t)cap;
    u8_t flags = TCP_WRITE_FLAG_COPY;
    if (chunk < len) {
        flags |= TCP_WRITE_FLAG_MORE;
    }
    err_t err = tcp_write(c->pcb, data, chunk, flags);
    if (err == ERR_MEM) {
        (void)tcp_output(c->pcb);
        return 0;
    }
    if (err != ERR_OK) {
        return -2;
    }
    (void)tcp_output(c->pcb);
    if (written_out) *written_out = (size_t)chunk;
    return 0;
}

uint32_t lwip_bridge_sndbuf(uint64_t conn_id) {
    if (!g_running) return 0;
    bridge_conn_t *c = conn_find(conn_id);
    if (!c || !c->pcb) return 0;
    return (uint32_t)tcp_sndbuf(c->pcb);
}

void lwip_bridge_recved(uint64_t conn_id, uint16_t len) {
    if (!g_running || len == 0) return;
    bridge_conn_t *c = conn_find(conn_id);
    if (!c || !c->pcb) return;
    tcp_recved(c->pcb, len);
}

void lwip_bridge_shutdown_write(uint64_t conn_id) {
    if (!g_running) return;
    bridge_conn_t *c = conn_find(conn_id);
    if (!c || !c->pcb) return;
    (void)tcp_shutdown(c->pcb, 0, 1);
    (void)tcp_output(c->pcb);
}

void lwip_bridge_close(uint64_t conn_id) {
    if (!g_running) return;
    bridge_conn_t *c = conn_find(conn_id);
    if (!c) return;
    struct tcp_pcb *pcb = c->pcb;
    c->pcb = NULL;
    conn_remove_and_free(c);
    if (pcb) {
        tcp_arg(pcb, NULL);
        tcp_recv(pcb, NULL);
        tcp_sent(pcb, NULL);
        tcp_poll(pcb, NULL, 0);
        tcp_err(pcb, NULL);
        if (tcp_close(pcb) != ERR_OK) {
            tcp_abort(pcb);
        }
    }
}

void lwip_bridge_abort(uint64_t conn_id) {
    if (!g_running) return;
    bridge_conn_t *c = conn_find(conn_id);
    if (!c) return;
    struct tcp_pcb *pcb = c->pcb;
    c->pcb = NULL;
    conn_remove_and_free(c);
    if (pcb) {
        tcp_arg(pcb, NULL);
        tcp_recv(pcb, NULL);
        tcp_sent(pcb, NULL);
        tcp_poll(pcb, NULL, 0);
        tcp_err(pcb, NULL);
        tcp_abort(pcb);
    }
}

uint32_t lwip_bridge_active_conns(void) {
    return atomic_load_explicit(&g_active_conns, memory_order_relaxed);
}
