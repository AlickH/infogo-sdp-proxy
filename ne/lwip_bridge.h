#ifndef FLAME_LWIP_BRIDGE_H
#define FLAME_LWIP_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Outbound IP packet callback (lwIP -> utun).
typedef void (*lwip_bridge_output_cb)(const uint8_t *pkt, size_t len, void *ctx);

/// Accepted transparent TCP connection callback.
/// src_ip/src_port = client (app) endpoint; dst_ip/dst_port = target destination.
typedef void (*lwip_bridge_accept_cb)(uint64_t conn_id,
                                      const char *src_ip, uint16_t src_port,
                                      const char *dst_ip, uint16_t dst_port,
                                      int is_v6, void *ctx);

/// Incoming payload callback (len > 0) or peer FIN EOF (is_eof != 0, len == 0).
typedef void (*lwip_bridge_recv_cb)(uint64_t conn_id,
                                    const uint8_t *data, size_t len,
                                    int is_eof, void *ctx);

/// Notification that peer ACKed `acked_len` bytes, freeing send buffer space.
typedef void (*lwip_bridge_sent_cb)(uint64_t conn_id, uint16_t acked_len, void *ctx);

/// Fatal TCP error/RST callback (PCB has already been freed by lwIP).
typedef void (*lwip_bridge_err_cb)(uint64_t conn_id, int err_code, void *ctx);

/// Initializes the single-threaded lwIP raw TCP bridge.
/// Must NOT be called if hev-socks5-tunnel has been initialized in the same process.
/// All lwip_bridge_* functions MUST be called from the same serial queue.
int lwip_bridge_init(uint16_t mtu,
                     lwip_bridge_output_cb on_output,
                     lwip_bridge_accept_cb on_accept,
                     lwip_bridge_recv_cb on_recv,
                     lwip_bridge_sent_cb on_sent,
                     lwip_bridge_err_cb on_err,
                     void *ctx);

/// Tears down all active connections, listener, and virtual netif.
void lwip_bridge_shutdown(void);

/// Feeds a raw IPv4 or IPv6 packet from PacketDispatcher into lwIP.
int lwip_bridge_input(const uint8_t *pkt, size_t len);

/// Drives lwIP TCP timers (call every 250ms on the serial lwIP queue).
void lwip_bridge_timer_tick(void);

/// Queues up to `min(len, tcp_sndbuf)` bytes on `conn_id` and flushes via tcp_output.
/// Sets `*written_out` to the number of bytes actually accepted (may be 0 if sndbuf full).
/// Returns 0 on success, -1 if connection not found or fatal error.
int lwip_bridge_write(uint64_t conn_id,
                      const uint8_t *data, size_t len,
                      size_t *written_out);

/// Returns current available tcp_sndbuf bytes for `conn_id` (0 if closed/unknown).
uint32_t lwip_bridge_sndbuf(uint64_t conn_id);

/// Advances lwIP receive window after upper layer consumes `len` bytes.
void lwip_bridge_recved(uint64_t conn_id, uint16_t len);

/// Half-closes the write side (sends FIN to app while keeping read side open).
void lwip_bridge_shutdown_write(uint64_t conn_id);

/// Gracefully closes the connection (falls back to tcp_abort if tcp_close fails).
void lwip_bridge_close(uint64_t conn_id);

/// Immediately aborts the connection (sends RST).
void lwip_bridge_abort(uint64_t conn_id);

/// Number of currently tracked active TCP connections (for metrics / leak checks).
uint32_t lwip_bridge_active_conns(void);

#ifdef __cplusplus
}
#endif

#endif /* FLAME_LWIP_BRIDGE_H */
