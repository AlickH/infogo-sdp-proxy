#include "HelperShims.h"

#include <arpa/inet.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <net/bpf.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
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
            if (si.psi.soi_kind == SOCKINFO_TCP) {
                lport = ntohs((uint16_t)si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport);
            } else if (si.psi.soi_kind == SOCKINFO_IN) {
                lport = ntohs((uint16_t)si.psi.soi_proto.pri_in.insi_lport);
            }
            if (lport == 0) continue;

            out_items[written].port = lport;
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
