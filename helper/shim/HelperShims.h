#ifndef FLAME_HELPER_SHIMS_H
#define FLAME_HELPER_SHIMS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <mach/message.h>

#ifdef __OBJC__
@class NSXPCConnection;
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Process attribution helpers
typedef struct {
    uint16_t port;
    uint16_t dst_port;
    uint8_t proto; // IPPROTO_TCP (6) or IPPROTO_UDP (17)
    pid_t pid;
} flame_port_pid_t;

typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t proto;     // IPPROTO_TCP (6) or IPPROTO_UDP (17)
    uint8_t is_syn;    // 1 if TCP pure SYN (SYN=1, ACK=0)
    pid_t pid;         // pth_pid
    pid_t epid;        // pth_epid (effective/responsible PID from kernel, <=0 if unavailable)
    char comm[24];     // pth_comm
    char ecomm[24];    // pth_ecomm
    char ifname[24];   // pth_ifname
} flame_pktap_event_t;

pid_t flame_responsible_pid(pid_t pid);
int flame_proc_pidpath(pid_t pid, char *buf, size_t buf_size);
int flame_proc_name(pid_t pid, char *buf, size_t buf_size);
int flame_proc_script_name(pid_t pid, char *buf, size_t buf_size);
int flame_scan_libproc_sockets(flame_port_pid_t *out_items, int max_items, pid_t skip_pid);

// Kernel PKTAP real-time attribution (macOS DLT_PKTAP + kernel BPF filter)
void *flame_pktap_open(char *active_if_buf, size_t active_if_len, char *errbuf, size_t errbuf_len);
int flame_pktap_fd(void *handle);
int flame_pktap_read_events(void *handle, flame_pktap_event_t *out_events, int max_events, int *out_raw_packets);
bool flame_pktap_stats(void *handle, uint32_t *out_recv, uint32_t *out_drop);
void flame_pktap_close(void *handle);
bool flame_pktap_parse_packet(const uint8_t *data, size_t len, flame_pktap_event_t *out);
bool flame_pktap_bpf_matches(const uint8_t *data, size_t len);

// Sysctl integer get/set (zero shell)
int flame_sysctl_get_int(const char *name, int *out_val);
int flame_sysctl_set_int(const char *name, int val);

// Interface validation (if_nametoindex + SIOCGIFFLAGS + physical type check)
bool flame_if_is_physical_eligible(const char *ifname);

// BPF helpers for DHCP (UDP dst 67 kernel filter)
int flame_bpf_open_and_configure(const char *ifname, uint32_t *out_buf_len);
int flame_bpf_open_and_configure_dhcp_probe(const char *ifname, uint32_t *out_buf_len);
int flame_bpf_open_and_configure_arp(const char *ifname, uint32_t *out_buf_len);
size_t flame_bpf_hdr_align(size_t x);

// Objective-C XPC audit_token_t extraction
#ifdef __OBJC__
bool flame_xpc_get_audit_token(NSXPCConnection *connection, audit_token_t *out_token);
#endif

#ifdef __cplusplus
}
#endif

#endif // FLAME_HELPER_SHIMS_H
