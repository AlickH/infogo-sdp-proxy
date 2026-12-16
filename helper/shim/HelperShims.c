#include "HelperShims.h"

#include <arpa/inet.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <net/bpf.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pcap/dlt.h>
#include <pcap/pcap.h>
#ifndef DLT_PKTAP
#define DLT_PKTAP 149
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/param.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <unistd.h>

pid_t flame_responsible_pid(pid_t pid) {
    if (pid <= 1) return pid;
    typedef pid_t (*resp_fn_t)(pid_t);
    static resp_fn_t fn = NULL;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        fn = (resp_fn_t)dlsym(RTLD_DEFAULT, "responsibility_get_pid_responsible_for_pid");
    });
    if (!fn) return pid;
    pid_t rpid = fn(pid);
    return (rpid > 1) ? rpid : pid;
}

int flame_proc_pidpath(pid_t pid, char *buf, size_t buf_size) {
    if (!buf || buf_size == 0) return -1;
    buf[0] = '\0';
    return proc_pidpath(pid, buf, (uint32_t)buf_size);
}

int flame_proc_name(pid_t pid, char *buf, size_t buf_size) {
    if (!buf || buf_size == 0) return -1;
    buf[0] = '\0';
    return proc_name(pid, buf, (uint32_t)buf_size);
}

static bool is_generic_script_stem(const char *s) {
    return strcmp(s, "index") == 0 || strcmp(s, "main") == 0
        || strcmp(s, "cli") == 0 || strcmp(s, "bin") == 0
        || strcmp(s, "app") == 0 || strcmp(s, "server") == 0
        || strcmp(s, "start") == 0 || strcmp(s, "run") == 0;
}

static bool is_skip_parent_dir(const char *s) {
    return strcmp(s, "dist") == 0 || strcmp(s, "build") == 0
        || strcmp(s, "lib") == 0 || strcmp(s, "src") == 0
        || strcmp(s, "bin") == 0 || strcmp(s, "out") == 0
        || strcmp(s, "cjs") == 0 || strcmp(s, "esm") == 0
        || strcmp(s, "node_modules") == 0;
}

static void strip_script_ext(char *name) {
    static const char *const exts[] = {
        ".mjs", ".cjs", ".mts", ".cts", ".js", ".ts", ".py", ".rb", ".sh", ".pl"
    };
    size_t len = strlen(name);
    for (size_t i = 0; i < sizeof(exts) / sizeof(exts[0]); i++) {
        size_t elen = strlen(exts[i]);
        if (len > elen && strcmp(name + len - elen, exts[i]) == 0) {
            name[len - elen] = '\0';
            return;
        }
    }
}

int flame_proc_script_name(pid_t pid, char *buf, size_t buf_size) {
    if (!buf || buf_size == 0 || pid <= 1) return 0;
    buf[0] = '\0';

    int mib[3] = { CTL_KERN, KERN_PROCARGS2, pid };
    char raw[8192];
    size_t size = sizeof(raw);
    if (sysctl(mib, 3, raw, &size, NULL, 0) != 0 || size < sizeof(int)) {
        return 0;
    }

    int argc = 0;
    memcpy(&argc, raw, sizeof(int));
    if (argc < 2 || argc > 1024) return 0;

    size_t pos = sizeof(int);
    // Skip exec_path
    while (pos < size && raw[pos] != '\0') pos++;
    while (pos < size && raw[pos] == '\0') pos++;
    if (pos >= size) return 0;

    // Skip argv[0]
    while (pos < size && raw[pos] != '\0') pos++;
    pos++;
    if (pos >= size) return 0;

    const char *script_arg = NULL;
    bool next_is_module = false;
    bool skip_next = false;

    for (int i = 1; i < argc && pos < size; i++) {
        const char *arg = raw + pos;
        size_t alen = strnlen(arg, size - pos);
        pos += alen + 1;
        if (alen == 0) continue;

        if (skip_next) {
            skip_next = false;
            continue;
        }
        if (next_is_module) {
            script_arg = arg;
            break;
        }
        if (arg[0] == '-') {
            if (strcmp(arg, "-e") == 0 || strcmp(arg, "--eval") == 0
                || strcmp(arg, "-c") == 0 || strcmp(arg, "-p") == 0
                || strcmp(arg, "--print") == 0) {
                return 0;
            }
            if (strcmp(arg, "-m") == 0) {
                next_is_module = true;
                continue;
            }
            if (strcmp(arg, "-r") == 0 || strcmp(arg, "--require") == 0
                || strcmp(arg, "--import") == 0 || strcmp(arg, "--loader") == 0
                || strcmp(arg, "-C") == 0 || strcmp(arg, "--conditions") == 0) {
                skip_next = true;
                continue;
            }
            continue;
        }
        script_arg = arg;
        break;
    }

    if (!script_arg || script_arg[0] == '\0') return 0;

    char copy[1024];
    strlcpy(copy, script_arg, sizeof(copy));
    // Remove trailing slashes
    size_t clen = strlen(copy);
    while (clen > 1 && copy[clen - 1] == '/') {
        copy[--clen] = '\0';
    }

    char *slash = strrchr(copy, '/');
    char *base = slash ? (slash + 1) : copy;
    if (base[0] == '\0') return 0;

    char stem[256];
    strlcpy(stem, base, sizeof(stem));
    strip_script_ext(stem);

    const char *chosen = stem;
    if (is_generic_script_stem(stem) && slash && slash > copy) {
        *slash = '\0';
        for (int depth = 0; depth < 3; depth++) {
            char *p = strrchr(copy, '/');
            char *dir = p ? (p + 1) : copy;
            if (dir[0] != '\0' && !is_skip_parent_dir(dir) && dir[0] != '.') {
                chosen = dir;
                break;
            }
            if (!p || p == copy) break;
            *p = '\0';
        }
    }

    if (!chosen || chosen[0] == '\0') return 0;
    strlcpy(buf, chosen, buf_size);
    return (int)strlen(buf);
}

int flame_scan_libproc_sockets(flame_port_pid_t *out_items, int max_items, pid_t skip_pid) {
    if (!out_items || max_items <= 0) return 0;

    int pid_count_est = proc_listallpids(NULL, 0);
    if (pid_count_est <= 0) return 0;

    int pid_cap = pid_count_est + 256;
    if (pid_cap > 32768) pid_cap = 32768;
    pid_t *pids = (pid_t *)malloc((size_t)pid_cap * sizeof(pid_t));
    if (!pids) return 0;

    int pid_count = proc_listallpids(pids, pid_cap * (int)sizeof(pid_t));
    if (pid_count <= 0) {
        free(pids);
        return 0;
    }

    size_t fd_buf_cap = 32768;
    struct proc_fdinfo *fd_buf = (struct proc_fdinfo *)malloc(fd_buf_cap);
    if (!fd_buf) {
        free(pids);
        return 0;
    }

    int written = 0;
    for (int i = 0; i < pid_count && written < max_items; i++) {
        pid_t pid = pids[i];
        if (pid <= 1 || pid == skip_pid) continue;

        int fdsz = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
        if (fdsz <= 0) continue;
        if ((size_t)fdsz > fd_buf_cap) {
            size_t next_cap = (size_t)fdsz + 4096;
            if (next_cap > 4 * 1024 * 1024) continue;
            struct proc_fdinfo *grown = (struct proc_fdinfo *)realloc(fd_buf, next_cap);
            if (!grown) continue;
            fd_buf = grown;
            fd_buf_cap = next_cap;
        }

        int got = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fd_buf, (int)fd_buf_cap);
        if (got <= 0) continue;

        int nfds = got / (int)sizeof(struct proc_fdinfo);
        for (int j = 0; j < nfds && written < max_items; j++) {
            if (fd_buf[j].proc_fdtype != PROX_FDTYPE_SOCKET) continue;

            struct socket_fdinfo si;
            int s = proc_pidfdinfo(pid, fd_buf[j].proc_fd, PROC_PIDFDSOCKETINFO, &si, (int)sizeof(si));
            if (s != (int)sizeof(si)) continue;

            int fam = si.psi.soi_family;
            if (fam != AF_INET && fam != AF_INET6) continue;

            uint16_t lport = 0;
            uint16_t fport = 0;
            uint8_t proto = 0;
            if (si.psi.soi_kind == SOCKINFO_TCP) {
                lport = ntohs((uint16_t)si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport);
                fport = ntohs((uint16_t)si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport);
                proto = IPPROTO_TCP;
            } else if (si.psi.soi_kind == SOCKINFO_IN) {
                lport = ntohs((uint16_t)si.psi.soi_proto.pri_in.insi_lport);
                fport = ntohs((uint16_t)si.psi.soi_proto.pri_in.insi_fport);
                proto = (si.psi.soi_protocol == IPPROTO_TCP) ? IPPROTO_TCP : IPPROTO_UDP;
            }
            if (lport == 0 || proto == 0) continue;

            out_items[written].port = lport;
            out_items[written].dst_port = fport;
            out_items[written].proto = proto;
            out_items[written].pid = pid;
            written++;
        }
    }

    free(fd_buf);
    free(pids);
    return written;
}

int flame_sysctl_get_int(const char *name, int *out_val) {
    if (!name || !out_val) return EINVAL;
    size_t len = sizeof(int);
    int val = 0;
    if (sysctlbyname(name, &val, &len, NULL, 0) != 0) {
        return errno ? errno : -1;
    }
    *out_val = val;
    return 0;
}

int flame_sysctl_set_int(const char *name, int val) {
    if (!name) return EINVAL;
    if (sysctlbyname(name, NULL, NULL, &val, sizeof(int)) != 0) {
        return errno ? errno : -1;
    }
    return 0;
}

bool flame_if_is_physical_eligible(const char *ifname) {
    if (!ifname || ifname[0] == '\0' || strlen(ifname) >= IFNAMSIZ) {
        return false;
    }
    // Reject known virtual / tunnel / peer-to-peer / loopback interfaces by prefix
    static const char *const blocked_prefixes[] = {
        "lo", "utun", "awdl", "llw", "anpi", "ap", "gif", "stf", "iptap", "pktap", "feth", "vmenet", "bridge"
    };
    for (size_t i = 0; i < sizeof(blocked_prefixes) / sizeof(blocked_prefixes[0]); i++) {
        size_t plen = strlen(blocked_prefixes[i]);
        if (strncmp(ifname, blocked_prefixes[i], plen) == 0) {
            return false;
        }
    }
    // Must exist in kernel interface table
    if (if_nametoindex(ifname) == 0) {
        return false;
    }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
    bool ok = false;
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0) {
        int flags = ifr.ifr_flags;
        if ((flags & IFF_UP) && (flags & IFF_RUNNING) &&
            !(flags & IFF_LOOPBACK) && !(flags & IFF_POINTOPOINT)) {
            ok = true;
        }
    }
    close(fd);
    return ok;
}

static int open_bpf_fd(void) {
    char dev[32];
    for (int i = 0; i < 128; i++) {
        snprintf(dev, sizeof(dev), "/dev/bpf%d", i);
        int fd = open(dev, O_RDWR | O_CLOEXEC);
        if (fd >= 0) return fd;
        if (errno != EBUSY) {
            continue;
        }
    }
    return -1;
}

static int configure_bpf_common(int fd, const char *ifname, uint32_t *out_buf_len) {
    if (!flame_if_is_physical_eligible(ifname)) {
        return -1;
    }
    uint32_t blen = 32768;
    ioctl(fd, BIOCSBLEN, &blen);

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
    if (ioctl(fd, BIOCSETIF, &ifr) < 0) {
        return -1;
    }
    uint32_t one = 1;
    uint32_t zero = 0;
    if (ioctl(fd, BIOCIMMEDIATE, &one) < 0) return -1;
    if (ioctl(fd, BIOCSSEESENT, &zero) < 0) return -1;
    if (ioctl(fd, BIOCSHDRCMPLT, &one) < 0) return -1;

    uint32_t actual_blen = 0;
    if (ioctl(fd, BIOCGBLEN, &actual_blen) < 0 || actual_blen == 0) {
        return -1;
    }
    if (out_buf_len) *out_buf_len = actual_blen;

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    return 0;
}

static int install_udp_dst_port_filter(int fd, uint16_t dst_port) {
    // Kernel-level BPF filter:
    //   EtherType == 0x0800 (IPv4)
    //   IP.proto == 17 (UDP)
    //   IP.frag_offset == 0 (no fragment offset)
    //   UDP.dstPort == dst_port
    struct bpf_insn insns[] = {
        // [0] Load EtherType (offset 12, half-word)
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
        // [1] If != 0x0800 (IPv4), jump to reject [10]
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0800, 0, 8),
        // [2] Load IP protocol (offset 14 + 9 = 23, byte)
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 23),
        // [3] If != 17 (UDP), jump to reject [10]
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 17, 0, 6),
        // [4] Load IP flags+frag offset (offset 14 + 6 = 20, half-word)
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 20),
        // [5] If MF (0x2000) or fragment offset (0x1FFF) != 0, jump to reject [10]
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x3FFF, 4, 0),
        // [6] Load IP header length into X: 4 * (P[14] & 0x0F)
        BPF_STMT(BPF_LDX | BPF_B | BPF_MSH, 14),
        // [7] Load UDP dst port: offset 14 + X + 2 = 16 + X
        BPF_STMT(BPF_LD | BPF_H | BPF_IND, 16),
        // [8] If == dst_port, accept [9], else reject [10]
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, dst_port, 0, 1),
        // [9] Accept full packet (up to 65535 bytes)
        BPF_STMT(BPF_RET | BPF_K, 65535),
        // [10] Reject
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    struct bpf_program prog = {
        .bf_len = (u_int)(sizeof(insns) / sizeof(insns[0])),
        .bf_insns = insns,
    };
    return ioctl(fd, BIOCSETF, &prog);
}

int flame_bpf_open_and_configure(const char *ifname, uint32_t *out_buf_len) {
    int fd = open_bpf_fd();
    if (fd < 0) return -1;
    if (configure_bpf_common(fd, ifname, out_buf_len) < 0 ||
        install_udp_dst_port_filter(fd, 67) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int flame_bpf_open_and_configure_dhcp_probe(const char *ifname, uint32_t *out_buf_len) {
    int fd = open_bpf_fd();
    if (fd < 0) return -1;
    if (configure_bpf_common(fd, ifname, out_buf_len) < 0 ||
        install_udp_dst_port_filter(fd, 68) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int flame_bpf_open_and_configure_arp(const char *ifname, uint32_t *out_buf_len) {
    int fd = open_bpf_fd();
    if (fd < 0) return -1;
    if (configure_bpf_common(fd, ifname, out_buf_len) < 0) {
        close(fd);
        return -1;
    }
    // Filter EtherType == 0x0806 (ARP)
    struct bpf_insn insns[] = {
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0806, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 256),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    struct bpf_program prog = {
        .bf_len = (u_int)(sizeof(insns) / sizeof(insns[0])),
        .bf_insns = insns,
    };
    if (ioctl(fd, BIOCSETF, &prog) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

size_t flame_bpf_hdr_align(size_t x) {
    return BPF_WORDALIGN(x);
}

// MARK: - Kernel PKTAP real-time attribution (Apple XNU DLT_PKTAP)

#define FLAME_PKTAP_IFXNAMESIZE 24
#define FLAME_PTH_TYPE_PACKET   1
#define FLAME_PTH_FLAG_DIR_OUT  0x00000002u

// ABI-frozen prefix of XNU `struct pktap_header` (bsd/net/pktap.h).
// Offsets 0..108 have been invariant since macOS 10.9; packet payload always
// begins at `pth_length + pth_frame_pre_length`.
typedef struct {
    uint32_t pth_length;
    uint32_t pth_type_next;
    uint32_t pth_dlt;
    char     pth_ifname[FLAME_PKTAP_IFXNAMESIZE];
    uint32_t pth_flags;
    uint32_t pth_protocol_family;
    uint32_t pth_frame_pre_length;
    uint32_t pth_frame_post_length;
    pid_t    pth_pid;
    char     pth_comm[MAXCOMLEN + 1];
    uint32_t pth_svc;
    uint16_t pth_iftype;
    uint16_t pth_ifunit;
    pid_t    pth_epid;
    char     pth_ecomm[MAXCOMLEN + 1];
} flame_pktap_hdr_prefix_t;

_Static_assert(offsetof(flame_pktap_hdr_prefix_t, pth_type_next) == 4, "pth_type_next offset");
_Static_assert(offsetof(flame_pktap_hdr_prefix_t, pth_flags) == 36, "pth_flags offset");
_Static_assert(offsetof(flame_pktap_hdr_prefix_t, pth_protocol_family) == 40, "pth_protocol_family offset");
_Static_assert(offsetof(flame_pktap_hdr_prefix_t, pth_frame_pre_length) == 44, "pth_frame_pre_length offset");
_Static_assert(offsetof(flame_pktap_hdr_prefix_t, pth_pid) == 52, "pth_pid offset");
_Static_assert(offsetof(flame_pktap_hdr_prefix_t, pth_epid) == 84, "pth_epid offset");

// Kernel-level BPF program on DLT_PKTAP:
// Passes ONLY outbound (PTH_FLAG_DIR_OUT) IPv4/IPv6 packets with valid pid (>0)
// that are either pure TCP SYN (SYN=1, ACK=0) or UDP. Drops 99.9%+ of data packets in kernel.
// Computes exact 16-bit little-endian `pth_length` (macOS XNU uses 280 = 0x0118 bytes) and
// handles both populated `pth_frame_pre_length` and `pth_frame_pre_length == 0` fallback for
// DLT_NULL/DLT_LOOP (+4) and DLT_EN10MB (+14).
static struct bpf_insn flame_pktap_bpf_insns[] = {
    /* [ 0] */ BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 4),
    /* [ 1] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, FLAME_PTH_TYPE_PACKET, 0, 53),
    /* [ 2] */ BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 36),
    /* [ 3] */ BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, FLAME_PTH_FLAG_DIR_OUT, 0, 51),
    /* [ 4] */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 52),
    /* [ 5] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 49, 0),
    /* [ 6] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0xFFFFFFFFu, 48, 0),
    // Exact LE16 pth_length = (data[1] << 8) + data[0] (supports 108, 280, etc.)
    /* [ 7] */ BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 1),
    /* [ 8] */ BPF_STMT(BPF_ALU | BPF_LSH | BPF_K, 8),
    /* [ 9] */ BPF_STMT(BPF_MISC | BPF_TAX, 0),
    /* [10] */ BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0),
    /* [11] */ BPF_STMT(BPF_ALU | BPF_ADD | BPF_X, 0),
    /* [12] */ BPF_STMT(BPF_ST, 0),
    // ip_offset = pth_length + pth_frame_pre_length
    /* [13] */ BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 44),
    /* [14] */ BPF_STMT(BPF_LDX | BPF_MEM, 0),
    /* [15] */ BPF_STMT(BPF_ALU | BPF_ADD | BPF_X, 0),
    /* [16] */ BPF_STMT(BPF_MISC | BPF_TAX, 0),
    /* [17] */ BPF_STMT(BPF_LD | BPF_B | BPF_IND, 0),
    /* [18] */ BPF_STMT(BPF_ALU | BPF_RSH | BPF_K, 4),
    /* [19] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 4, 17, 0),
    /* [20] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 6, 27, 0),
    // Fallback when pth_frame_pre_length == 0 with DLT_NULL/DLT_LOOP (+4) or DLT_EN10MB (+14)
    /* [21] */ BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 44),
    /* [22] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 32),
    /* [23] */ BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 8),
    /* [24] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, DLT_NULL, 2, 0),
    /* [25] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, DLT_LOOP, 1, 0),
    /* [26] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, DLT_EN10MB, 2, 28),
    /* [27] */ BPF_STMT(BPF_LD | BPF_IMM, 4),
    /* [28] */ BPF_JUMP(BPF_JMP | BPF_JA, 1, 0, 0),
    /* [29] */ BPF_STMT(BPF_LD | BPF_IMM, 14),
    /* [30] */ BPF_STMT(BPF_LDX | BPF_MEM, 0),
    /* [31] */ BPF_STMT(BPF_ALU | BPF_ADD | BPF_X, 0),
    /* [32] */ BPF_STMT(BPF_MISC | BPF_TAX, 0),
    /* [33] */ BPF_STMT(BPF_LD | BPF_B | BPF_IND, 0),
    /* [34] */ BPF_STMT(BPF_ALU | BPF_RSH | BPF_K, 4),
    /* [35] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 4, 1, 0),
    /* [36] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 6, 11, 18),
    // IPv4 branch
    /* [37] */ BPF_STMT(BPF_LD | BPF_B | BPF_IND, 9),
    /* [38] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_UDP, 15, 0),
    /* [39] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_TCP, 0, 15),
    /* [40] */ BPF_STMT(BPF_LD | BPF_B | BPF_IND, 0),
    /* [41] */ BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0F),
    /* [42] */ BPF_STMT(BPF_ALU | BPF_LSH | BPF_K, 2),
    /* [43] */ BPF_STMT(BPF_ALU | BPF_ADD | BPF_X, 0),
    /* [44] */ BPF_STMT(BPF_MISC | BPF_TAX, 0),
    /* [45] */ BPF_STMT(BPF_LD | BPF_B | BPF_IND, 13),
    /* [46] */ BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x12),
    /* [47] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x02, 6, 7),
    // IPv6 branch
    /* [48] */ BPF_STMT(BPF_LD | BPF_B | BPF_IND, 6),
    /* [49] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_UDP, 4, 0),
    /* [50] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_TCP, 0, 4),
    /* [51] */ BPF_STMT(BPF_LD | BPF_B | BPF_IND, 53),
    /* [52] */ BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x12),
    /* [53] */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x02, 0, 1),
    /* [54] */ BPF_STMT(BPF_RET | BPF_K, 640),
    /* [55] */ BPF_STMT(BPF_RET | BPF_K, 0),
};

bool flame_pktap_bpf_matches(const uint8_t *data, size_t len) {
    if (!data || len == 0) return false;
    struct bpf_program prog = {
        .bf_len = (u_int)(sizeof(flame_pktap_bpf_insns) / sizeof(flame_pktap_bpf_insns[0])),
        .bf_insns = flame_pktap_bpf_insns,
    };
    struct pcap_pkthdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.caplen = (bpf_u_int32)len;
    hdr.len = (bpf_u_int32)len;
    return pcap_offline_filter(&prog, &hdr, data) != 0;
}

static bool flame_looks_like_ip(const uint8_t *p, size_t avail) {
    if (avail < 20) return false;
    uint8_t ver = p[0] >> 4;
    if (ver == 4) {
        return (p[0] & 0x0F) >= 5;
    }
    return ver == 6 && avail >= 40;
}

bool flame_pktap_parse_packet(const uint8_t *data, size_t len, flame_pktap_event_t *out) {
    if (!data || !out || len < offsetof(flame_pktap_hdr_prefix_t, pth_svc)) {
        return false;
    }
    flame_pktap_hdr_prefix_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    size_t copy_len = len < sizeof(hdr) ? len : sizeof(hdr);
    memcpy(&hdr, data, copy_len);

    if (hdr.pth_type_next != FLAME_PTH_TYPE_PACKET) return false;
    if ((hdr.pth_flags & FLAME_PTH_FLAG_DIR_OUT) == 0) return false;
    if (hdr.pth_pid <= 0) return false;
    if (hdr.pth_length < offsetof(flame_pktap_hdr_prefix_t, pth_svc)) return false;

    size_t ip_offset = (size_t)hdr.pth_length + (size_t)hdr.pth_frame_pre_length;
    if (ip_offset >= len || !flame_looks_like_ip(data + ip_offset, len - ip_offset)) {
        // Fallback when pth_frame_pre_length == 0 on DLT_NULL/DLT_LOOP/DLT_EN10MB
        size_t link_hdr = 0;
        if (hdr.pth_dlt == DLT_NULL || hdr.pth_dlt == DLT_LOOP) {
            link_hdr = 4;
        } else if (hdr.pth_dlt == DLT_EN10MB) {
            link_hdr = 14;
            if ((size_t)hdr.pth_length + 18 <= len &&
                data[hdr.pth_length + 12] == 0x81 && data[hdr.pth_length + 13] == 0x00) {
                link_hdr = 18;
            }
        }
        size_t alt_offset = (size_t)hdr.pth_length + link_hdr;
        if (alt_offset == ip_offset || alt_offset >= len || !flame_looks_like_ip(data + alt_offset, len - alt_offset)) {
            return false;
        }
        ip_offset = alt_offset;
    }

    const uint8_t *ip = data + ip_offset;
    size_t ip_avail = len - ip_offset;
    uint8_t ver = ip[0] >> 4;

    uint8_t proto = 0;
    size_t l4_offset = 0;
    if (ver == 4) {
        size_t ihl = (size_t)(ip[0] & 0x0F) * 4;
        if (ihl < 20 || ihl > ip_avail) return false;
        // Skip non-first IPv4 fragments (offset != 0)
        uint16_t frag = ((uint16_t)ip[6] << 8) | ip[7];
        if ((frag & 0x1FFF) != 0) return false;
        proto = ip[9];
        l4_offset = ihl;
    } else if (ver == 6) {
        if (ip_avail < 40) return false;
        proto = ip[6];
        l4_offset = 40;
    } else {
        return false;
    }

    if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) return false;
    if (ip_avail < l4_offset + 4) return false;

    const uint8_t *l4 = ip + l4_offset;
    size_t l4_avail = ip_avail - l4_offset;
    uint16_t src_port = ((uint16_t)l4[0] << 8) | l4[1];
    uint16_t dst_port = ((uint16_t)l4[2] << 8) | l4[3];
    if (src_port == 0) return false;

    uint8_t is_syn = 0;
    if (proto == IPPROTO_TCP) {
        if (l4_avail < 14) return false;
        uint8_t tcp_flags = l4[13];
        if ((tcp_flags & 0x12) == 0x02) {
            is_syn = 1;
        }
    }

    memset(out, 0, sizeof(*out));
    out->src_port = src_port;
    out->dst_port = dst_port;
    out->proto = proto;
    out->is_syn = is_syn;
    out->pid = hdr.pth_pid;
    if (hdr.pth_length >= offsetof(flame_pktap_hdr_prefix_t, pth_epid) + sizeof(pid_t) && hdr.pth_epid > 0) {
        out->epid = hdr.pth_epid;
    } else {
        out->epid = 0;
    }
    memcpy(out->comm, hdr.pth_comm, MAXCOMLEN);
    out->comm[MAXCOMLEN] = '\0';
    if (hdr.pth_length >= offsetof(flame_pktap_hdr_prefix_t, pth_ecomm) + MAXCOMLEN + 1) {
        memcpy(out->ecomm, hdr.pth_ecomm, MAXCOMLEN);
        out->ecomm[MAXCOMLEN] = '\0';
    }
    memcpy(out->ifname, hdr.pth_ifname, FLAME_PKTAP_IFXNAMESIZE - 1);
    out->ifname[FLAME_PKTAP_IFXNAMESIZE - 1] = '\0';
    return true;
}

typedef struct {
    pcap_t *pcap;
    int fd;
} flame_pktap_handle_t;

typedef struct {
    flame_pktap_event_t *out;
    int max_events;
    int count;
} flame_pktap_dispatch_ctx_t;

static void flame_pktap_cb(u_char *user, const struct pcap_pkthdr *h, const u_char *bytes) {
    flame_pktap_dispatch_ctx_t *ctx = (flame_pktap_dispatch_ctx_t *)user;
    if (!ctx || !h || !bytes || ctx->count >= ctx->max_events) return;
    flame_pktap_event_t ev;
    if (flame_pktap_parse_packet(bytes, (size_t)h->caplen, &ev)) {
        ctx->out[ctx->count++] = ev;
    }
}

void *flame_pktap_open(char *active_if_buf, size_t active_if_len, char *errbuf, size_t errbuf_len) {
    if (active_if_buf && active_if_len > 0) active_if_buf[0] = '\0';
    if (errbuf && errbuf_len > 0) errbuf[0] = '\0';

    // Use `pktap,all` so all dynamic utun* interfaces (even recreated after VPN reconnect),
    // lo0 (LocalProxyServer), and physical NICs are covered; kernel BPF drops 99.9%+ non-SYN/non-UDP frames.
    // Apple libpcap requires `pcap_set_want_pktap(cand, 1)` before `pcap_activate` to deliver DLT_PKTAP
    // instead of defaulting to DLT_RAW (12).
    typedef int (*want_pktap_fn_t)(pcap_t *, int);
    static want_pktap_fn_t set_want_pktap_fn = NULL;
    static dispatch_once_t want_pktap_once;
    dispatch_once(&want_pktap_once, ^{
        set_want_pktap_fn = (want_pktap_fn_t)dlsym(RTLD_DEFAULT, "pcap_set_want_pktap");
    });

    const char *candidates[] = { "iptap", "pktap,all", "pktap" };
    char pcap_err[PCAP_ERRBUF_SIZE];
    pcap_t *p = NULL;
    const char *chosen = NULL;

    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        memset(pcap_err, 0, sizeof(pcap_err));
        pcap_t *cand = pcap_create(candidates[i], pcap_err);
        if (!cand) continue;
        (void)pcap_set_snaplen(cand, 640);
        (void)pcap_set_promisc(cand, 0);
        (void)pcap_set_buffer_size(cand, 2 * 1024 * 1024);
        (void)pcap_set_immediate_mode(cand, 1);
        (void)pcap_set_timeout(cand, 1000);
        if (set_want_pktap_fn) {
            (void)set_want_pktap_fn(cand, 1);
        }
        if (pcap_activate(cand) >= 0) {
            int dlt = pcap_datalink(cand);
            if (dlt != DLT_PKTAP) {
                (void)pcap_set_datalink(cand, DLT_PKTAP);
                dlt = pcap_datalink(cand);
            }
            if (dlt == DLT_PKTAP) {
                p = cand;
                chosen = candidates[i];
                break;
            }
            snprintf(pcap_err, sizeof(pcap_err), "unexpected datalink=%d (expected DLT_PKTAP=%d, want_pktap=%s)",
                     dlt, DLT_PKTAP, set_want_pktap_fn ? "yes" : "no");
        } else {
            strlcpy(pcap_err, pcap_geterr(cand), sizeof(pcap_err));
        }
        pcap_close(cand);
    }

    if (!p) {
        if (errbuf && errbuf_len > 0) strlcpy(errbuf, pcap_err, errbuf_len);
        return NULL;
    }

    if (pcap_setnonblock(p, 1, pcap_err) != 0) {
        if (errbuf && errbuf_len > 0) strlcpy(errbuf, pcap_err, errbuf_len);
        pcap_close(p);
        return NULL;
    }

    int fd = pcap_get_selectable_fd(p);
    if (fd < 0) {
        if (errbuf && errbuf_len > 0) strlcpy(errbuf, "pcap_get_selectable_fd failed", errbuf_len);
        pcap_close(p);
        return NULL;
    }

    // Install kernel BPF filter directly on the underlying BPF fd (libpcap rejects pcap_compile on DLT_PKTAP).
    struct bpf_program prog = {
        .bf_len = (u_int)(sizeof(flame_pktap_bpf_insns) / sizeof(flame_pktap_bpf_insns[0])),
        .bf_insns = flame_pktap_bpf_insns,
    };
    if (ioctl(fd, BIOCSETF, &prog) < 0) {
        // Non-fatal fallback: user-space parser still filters, but log the reason in errbuf.
        if (errbuf && errbuf_len > 0) {
            snprintf(errbuf, errbuf_len, "BIOCSETF warning errno=%d", errno);
        }
    }

    flame_pktap_handle_t *h = (flame_pktap_handle_t *)calloc(1, sizeof(flame_pktap_handle_t));
    if (!h) {
        pcap_close(p);
        return NULL;
    }
    h->pcap = p;
    h->fd = fd;
    if (active_if_buf && active_if_len > 0 && chosen) {
        strlcpy(active_if_buf, chosen, active_if_len);
    }
    return h;
}

int flame_pktap_fd(void *handle) {
    flame_pktap_handle_t *h = (flame_pktap_handle_t *)handle;
    return h ? h->fd : -1;
}

int flame_pktap_read_events(void *handle, flame_pktap_event_t *out_events, int max_events, int *out_raw_packets) {
    if (out_raw_packets) *out_raw_packets = 0;
    flame_pktap_handle_t *h = (flame_pktap_handle_t *)handle;
    if (!h || !h->pcap || !out_events || max_events <= 0) return -1;
    flame_pktap_dispatch_ctx_t ctx = {
        .out = out_events,
        .max_events = max_events,
        .count = 0,
    };
    int rc = pcap_dispatch(h->pcap, max_events, flame_pktap_cb, (u_char *)&ctx);
    if (rc < 0) return -1;
    if (out_raw_packets) *out_raw_packets = rc;
    return ctx.count;
}

bool flame_pktap_stats(void *handle, uint32_t *out_recv, uint32_t *out_drop) {
    flame_pktap_handle_t *h = (flame_pktap_handle_t *)handle;
    if (!h || !h->pcap) return false;
    struct pcap_stat st;
    memset(&st, 0, sizeof(st));
    if (pcap_stats(h->pcap, &st) != 0) return false;
    if (out_recv) *out_recv = st.ps_recv;
    if (out_drop) *out_drop = st.ps_drop;
    return true;
}

void flame_pktap_close(void *handle) {
    flame_pktap_handle_t *h = (flame_pktap_handle_t *)handle;
    if (!h) return;
    if (h->pcap) pcap_close(h->pcap);
    free(h);
}
