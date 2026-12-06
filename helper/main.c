// FlameHelper：把「本地端口 → 发起进程」通过本机只读 HTTP 提供给 Flame。
//
// 以 root LaunchDaemon 运行，原因有二：
//  - 沙箱进程读不到别的进程（proc_pidinfo 返回 EPERM），必须由沙箱外 root 扫描；
//  - 非沙箱进程写 App Group 容器会被容器保护拒绝，因此通过 127.0.0.1 只读 HTTP 暴露。
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MAX_ENTRIES 8192
#define HISTORY_SECONDS 900
#define SCAN_INTERVAL_SEC 2
#define LISTEN_PORT 19517
#define PUSH_PORT 19518

struct port_entry {
    int port;
    int pid;
    time_t last_seen;
    char name[256];
    char path[PATH_MAX];
};

static struct port_entry entries[MAX_ENTRIES];
static int entry_count = 0;
static int port_index[65536];
static int index_initialized = 0;

static void ensure_index(void) {
    if (index_initialized) return;
    for (int i = 0; i < 65536; i++) {
        port_index[i] = -1;
    }
    index_initialized = 1;
}

static void upsert(int port, int pid, const char *name, const char *path, time_t now) {
    if (port <= 0 || port >= 65536) return;
    ensure_index();

    int slot = port_index[port];
    if (slot < 0) {
        if (entry_count < MAX_ENTRIES) {
            slot = entry_count++;
        } else {
            // 优先回收超过 HISTORY_SECONDS 的过期槽位；全未过期时淘汰最旧 last_seen。
            int oldest_idx = 0;
            time_t oldest_ts = entries[0].last_seen;
            slot = -1;
            for (int i = 0; i < MAX_ENTRIES; i++) {
                if (now - entries[i].last_seen > HISTORY_SECONDS) {
                    slot = i;
                    break;
                }
                if (entries[i].last_seen < oldest_ts) {
                    oldest_ts = entries[i].last_seen;
                    oldest_idx = i;
                }
            }
            if (slot < 0) slot = oldest_idx;
            int old_port = entries[slot].port;
            if (old_port > 0 && old_port < 65536 && port_index[old_port] == slot) {
                port_index[old_port] = -1;
            }
        }
        port_index[port] = slot;
        entries[slot].port = port;
    }

    entries[slot].pid = pid;
    entries[slot].last_seen = now;
    snprintf(entries[slot].name, sizeof(entries[slot].name), "%s", name ? name : "");
    snprintf(entries[slot].path, sizeof(entries[slot].path), "%s", path ? path : "");
}

static size_t append_raw(char *out, size_t cap, size_t used, const char *s, size_t slen) {
    if (used >= cap) return cap;
    size_t avail = cap - used;
    if (slen >= avail) return cap;
    memcpy(out + used, s, slen);
    return used + slen;
}

static size_t append_json_escaped(char *out, size_t cap, size_t used, const char *s) {
    if (!s) return used;
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        unsigned char c = *p;
        char esc[7];
        size_t elen = 0;
        switch (c) {
        case '"':
            esc[0] = '\\'; esc[1] = '"'; elen = 2;
            break;
        case '\\':
            esc[0] = '\\'; esc[1] = '\\'; elen = 2;
            break;
        case '\b':
            esc[0] = '\\'; esc[1] = 'b'; elen = 2;
            break;
        case '\f':
            esc[0] = '\\'; esc[1] = 'f'; elen = 2;
            break;
        case '\n':
            esc[0] = '\\'; esc[1] = 'n'; elen = 2;
            break;
        case '\r':
            esc[0] = '\\'; esc[1] = 'r'; elen = 2;
            break;
        case '\t':
            esc[0] = '\\'; esc[1] = 't'; elen = 2;
            break;
        default:
            if (c < 0x20) {
                snprintf(esc, sizeof(esc), "\\u%04x", c);
                elen = 6;
            } else {
                esc[0] = (char)c;
                elen = 1;
            }
            break;
        }
        used = append_raw(out, cap, used, esc, elen);
        if (used >= cap) return cap;
    }
    return used;
}

static size_t build_json(char *out, size_t cap, time_t now) {
    if (!out || cap < 32) return 0;
    int head_n = snprintf(out, cap, "{\"updatedAt\":%ld,\"ports\":{", (long)now);
    if (head_n < 0 || (size_t)head_n >= cap - 3) return 0;
    size_t used = (size_t)head_n;
    int first = 1;

    for (int i = 0; i < entry_count; i++) {
        if (now - entries[i].last_seen > HISTORY_SECONDS) continue;
        size_t save = used;
        char prefix[128];
        int pn = snprintf(prefix, sizeof(prefix),
                          "%s\"%d\":{\"pid\":%d,\"lastSeen\":%ld,\"name\":\"",
                          first ? "" : ",", entries[i].port, entries[i].pid,
                          (long)entries[i].last_seen);
        if (pn < 0 || (size_t)pn >= sizeof(prefix)) { used = save; break; }

        size_t pos = append_raw(out, cap - 3, used, prefix, (size_t)pn);
        pos = append_json_escaped(out, cap - 3, pos, entries[i].name);
        pos = append_raw(out, cap - 3, pos, "\",\"path\":\"", 10);
        pos = append_json_escaped(out, cap - 3, pos, entries[i].path);
        pos = append_raw(out, cap - 3, pos, "\"}", 2);
        if (pos >= cap - 3) {
            used = save;
            break;
        }
        used = pos;
        first = 0;
    }

    if (used + 2 < cap) {
        out[used++] = '}';
        out[used++] = '}';
        out[used] = '\0';
    }
    return used;
}

static void scan(time_t now) {
    pid_t self_pid = getpid();
    int size = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (size <= 0) return;
    pid_t *pids = malloc((size_t)size);
    if (!pids) return;
    int n = proc_listpids(PROC_ALL_PIDS, 0, pids, size);
    int count = n / (int)sizeof(pid_t);

    for (int i = 0; i < count; i++) {
        pid_t pid = pids[i];
        if (pid <= 0 || pid == self_pid) continue;
        int fdsize = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
        if (fdsize <= 0) continue;
        struct proc_fdinfo *fds = malloc((size_t)fdsize);
        if (!fds) continue;
        int got = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, fdsize);
        if (got <= 0) { free(fds); continue; }
        int nfds = got / (int)sizeof(struct proc_fdinfo);

        int resolved_path = 0;
        char exe[PROC_PIDPATHINFO_MAXSIZE];
        const char *name = "";

        for (int j = 0; j < nfds; j++) {
            if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            struct socket_fdinfo sfi;
            if (proc_pidfdinfo(pid, fds[j].proc_fd, PROC_PIDFDSOCKETINFO, &sfi, sizeof(sfi)) <= 0) continue;
            int lport = 0;
            if (sfi.psi.soi_kind == SOCKINFO_TCP) {
                lport = ntohs(sfi.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport);
            } else if (sfi.psi.soi_kind == SOCKINFO_IN) {
                // UDP：QUIC 等流量走这里，不记录会漏掉一整类请求。
                lport = ntohs(sfi.psi.soi_proto.pri_in.insi_lport);
            }
            if (lport == 0) continue;
            if (!resolved_path) {
                exe[0] = '\0';
                proc_pidpath(pid, exe, sizeof(exe));
                const char *slash = strrchr(exe, '/');
                name = slash ? slash + 1 : exe;
                resolved_path = 1;
            }
            upsert(lport, pid, name, exe, now);
        }
        free(fds);
    }
    free(pids);
}

/// 只查一个端口。NE 在连接刚建立时推送端口，此时客户端的 socket 一定还在，
/// 直接定位到进程，避免轮询扫描错过短连接。
static void scan_port(int port, time_t now) {
    pid_t self_pid = getpid();
    int size = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (size <= 0) return;
    pid_t *pids = malloc((size_t)size);
    if (!pids) return;
    int n = proc_listpids(PROC_ALL_PIDS, 0, pids, size);
    int count = n / (int)sizeof(pid_t);

    for (int i = 0; i < count; i++) {
        pid_t pid = pids[i];
        if (pid <= 0 || pid == self_pid) continue;
        int fdsize = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
        if (fdsize <= 0) continue;
        struct proc_fdinfo *fds = malloc((size_t)fdsize);
        if (!fds) continue;
        int got = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, fdsize);
        if (got <= 0) { free(fds); continue; }
        int nfds = got / (int)sizeof(struct proc_fdinfo);

        for (int j = 0; j < nfds; j++) {
            if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            struct socket_fdinfo sfi;
            if (proc_pidfdinfo(pid, fds[j].proc_fd, PROC_PIDFDSOCKETINFO, &sfi, sizeof(sfi)) <= 0) continue;
            int lport = 0;
            if (sfi.psi.soi_kind == SOCKINFO_TCP) {
                lport = ntohs(sfi.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport);
            } else if (sfi.psi.soi_kind == SOCKINFO_IN) {
                lport = ntohs(sfi.psi.soi_proto.pri_in.insi_lport);
            }
            if (lport != port) continue;
            char exe[PROC_PIDPATHINFO_MAXSIZE];
            exe[0] = '\0';
            proc_pidpath(pid, exe, sizeof(exe));
            const char *slash = strrchr(exe, '/');
            const char *name = slash ? slash + 1 : exe;
            upsert(lport, pid, name, exe, now);
            free(fds);
            free(pids);
            return;
        }
        free(fds);
    }
    free(pids);
}

static void write_all(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = write(fd, buf + sent, len - sent);
        if (w <= 0) break;
        sent += (size_t)w;
    }
}

static void serve(int fd, const char *json, size_t len) {
    struct timeval rtv = { .tv_sec = 1, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
    char request[1024];
    ssize_t r = read(fd, request, sizeof(request) - 1);
    if (r <= 0) return;
    request[r] = '\0';

    if (strncmp(request, "GET /mapping", 12) != 0 && strncmp(request, "GET / ", 6) != 0) {
        const char *not_found =
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        write_all(fd, not_found, strlen(not_found));
        return;
    }

    char header[256];
    int hn = snprintf(header, sizeof(header),
                      "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                      "Content-Length: %zu\r\nConnection: close\r\n\r\n", len);
    if (hn <= 0 || (size_t)hn >= sizeof(header)) return;
    write_all(fd, header, (size_t)hn);
    write_all(fd, json, len);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        fprintf(stderr, "FlameHelper: tcp socket failed errno=%d\n", errno);
        return 1;
    }
    int one = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(LISTEN_PORT);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "FlameHelper: tcp bind %d failed errno=%d\n", LISTEN_PORT, errno);
        close(listen_fd);
        return 1;
    }
    if (listen(listen_fd, 16) < 0) {
        fprintf(stderr, "FlameHelper: tcp listen failed errno=%d\n", errno);
        close(listen_fd);
        return 1;
    }

    int push_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (push_fd >= 0) {
        struct sockaddr_in push_addr;
        memset(&push_addr, 0, sizeof(push_addr));
        push_addr.sin_family = AF_INET;
        push_addr.sin_port = htons(PUSH_PORT);
        push_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(push_fd, (struct sockaddr *)&push_addr, sizeof(push_addr)) < 0) {
            fprintf(stderr, "FlameHelper: udp bind %d failed errno=%d\n", PUSH_PORT, errno);
            close(push_fd);
            push_fd = -1;
        }
    }

    char *json = malloc(4 * 1024 * 1024);
    if (!json) return 1;

    time_t last_scan = time(NULL);
    scan(last_scan);

    for (;;) {
        fd_set set;
        FD_ZERO(&set);
        FD_SET(listen_fd, &set);
        if (push_fd >= 0) FD_SET(push_fd, &set);
        int maxfd = listen_fd > push_fd ? listen_fd : push_fd;
        struct timeval tv = { .tv_sec = SCAN_INTERVAL_SEC, .tv_usec = 0 };
        int ready = select(maxfd + 1, &set, NULL, NULL, &tv);

        time_t now = time(NULL);
        if (ready > 0 && push_fd >= 0 && FD_ISSET(push_fd, &set)) {
            char buf[64];
            ssize_t r = recv(push_fd, buf, sizeof(buf) - 1, 0);
            if (r > 0) {
                buf[r] = '\0';
                int port = atoi(buf);
                if (port > 0 && port < 65536) {
                    scan_port(port, now);
                }
            }
        }
        if (ready > 0 && FD_ISSET(listen_fd, &set)) {
            int fd = accept(listen_fd, NULL, NULL);
            if (fd >= 0) {
                size_t len = build_json(json, 4 * 1024 * 1024, now);
                serve(fd, json, len);
                close(fd);
            }
        }
        if (now - last_scan >= SCAN_INTERVAL_SEC) {
            last_scan = now;
            scan(now);
        }
    }
}
