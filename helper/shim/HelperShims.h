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
    pid_t pid;
} flame_port_pid_t;

pid_t flame_responsible_pid(pid_t pid);
int flame_proc_pidpath(pid_t pid, char *buf, size_t buf_size);
int flame_proc_name(pid_t pid, char *buf, size_t buf_size);
int flame_proc_script_name(pid_t pid, char *buf, size_t buf_size);
int flame_scan_libproc_sockets(flame_port_pid_t *out_items, int max_items, pid_t skip_pid);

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
