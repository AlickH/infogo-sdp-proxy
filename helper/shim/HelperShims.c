#include "HelperShims.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <net/bpf.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <unistd.h>

pid_t flame_responsible_pid(pid_t pid) {
    if (pid <= 1) return pid;
    typedef pid_t (*resp_fn_t)(pid_t);
    static resp_fn_t fn = NULL;
    static int looked_up = 0;
    if (!looked_up) {
        looked_up = 1;
        fn = (resp_fn_t)dlsym(RTLD_DEFAULT, "responsibility_get_pid_responsible_for_pid");
    }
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
    for (int i = 0; i < 64; i++) {
        snprintf(dev, sizeof(dev), "/dev/bpf%d", i);
        int fd = open(dev, O_RDWR);
        if (fd >= 0) return fd;
        if (errno != EBUSY) {
            // Try next anyway in case of sparse devices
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
        // [5] If fragment offset bits (0x1FFF) != 0, jump to reject [10]
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x1FFF, 4, 0),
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
