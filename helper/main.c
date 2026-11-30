// FlameHelper：把「本地端口 → 发起进程」通过本机 HTTP 提供给 Flame。
//
// 两个约束决定了这个形态：
//  - 沙箱进程读不到别的进程（proc_pidinfo 返回 EPERM），扫描必须发生在沙箱外；
//  - 沙箱外的进程写别人 App Group 容器又被容器保护拒绝（除非拿到完全磁盘访问），
//    所以不走文件，改成 127.0.0.1 上的只读 HTTP。
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <sys/select.h>
#include <stdarg.h>

#define MAX_ENTRIES 8192
#define HISTORY_SECONDS 900
#define SCAN_INTERVAL 0.5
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
static int entry_count;

static struct port_entry *find(int port) {
    for (int i = 0; i < entry_count; i++) {
        if (entries[i].port == port) return &entries[i];
    }
    return NULL;
}

static void upsert(int port, int pid, const char *name, const char *path, time_t now) {
    struct port_entry *e = find(port);
    if (!e) {
        if (entry_count >= MAX_ENTRIES) return;
        e = &entries[entry_count++];
        e->port = port;
    }
    e->pid = pid;
    e->last_seen = now;
    snprintf(e->name, sizeof(e->name), "%s", name);
    snprintf(e->path, sizeof(e->path), "%s", path);
}

static FILE *logfile(void) {
    return fopen("/tmp/flamehelper.log", "a");
}

static void logf(const char *fmt, ...) {
    FILE *f = logfile();
    if (!f) return;
    va_list args;
    va_start(args, fmt);
    vfprintf(f, fmt, args);
    va_end(args);
    fclose(f);
}

static void scan(time_t now) {
    int size = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (size <= 0) return;
    pid_t *pids = malloc(size);
    int n = proc_listpids(PROC_ALL_PIDS, 0, pids, size);
    int count = n / (int)sizeof(pid_t);
    for (int i = 0; i < count; i++) {
        pid_t pid = pids[i];
        if (pid <= 0) continue;
        int fdsize = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
        if (fdsize <= 0) continue;
        struct proc_fdinfo *fds = malloc(fdsize);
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
                // UDP：QUIC 等流量走这里，不记录会漏掉一整类请求。
                lport = ntohs(sfi.psi.soi_proto.pri_in.insi_lport);
            }
            if (lport == 0) continue;
            char exe[PROC_PIDPATHINFO_MAXSIZE] = {0};
            proc_pidpath(pid, exe, sizeof(exe));
            const char *name = strrchr(exe, '/');
            name = name ? name + 1 : exe;
            upsert(lport, pid, name, exe, now);
        }
        free(fds);
    }
    free(pids);
}

/// 只查一个端口。NE 在连接刚建立时推送端口，此时客户端的 socket 一定还在，
/// 直接定位到进程，避免轮询扫描错过短连接。
static void scan_port(int port, time_t now) {
    int size = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (size <= 0) return;
    pid_t *pids = malloc(size);
    int n = proc_listpids(PROC_ALL_PIDS, 0, pids, size);
    int count = n / (int)sizeof(pid_t);
    for (int i = 0; i < count; i++) {
        pid_t pid = pids[i];
        if (pid <= 0) continue;
        int fdsize = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
        if (fdsize <= 0) continue;
        struct proc_fdinfo *fds = malloc(fdsize);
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
            char exe[PROC_PIDPATHINFO_MAXSIZE] = {0};
            proc_pidpath(pid, exe, sizeof(exe));
            const char *name = strrchr(exe, '/');
            name = name ? name + 1 : exe;
            upsert(lport, pid, name, exe, now);
            logf("%ld push port=%d pid=%d name=%s\n", (long)now, port, pid, name);
            free(fds);
            free(pids);
            return;
        }
        free(fds);
    }
    free(pids);
    logf("%ld push miss port=%d\n", (long)now, port);
}

static size_t build_json(char *out, size_t cap, time_t now) {
    size_t used = snprintf(out, cap, "{\"updatedAt\":%ld,\"ports\":{", (long)now);
    int first = 1;
    for (int i = 0; i < entry_count; i++) {
        if (now - entries[i].last_seen > HISTORY_SECONDS) continue;
        int n = snprintf(out + used, cap - used,
                         "%s\"%d\":{\"pid\":%d,\"lastSeen\":%ld,\"name\":\"%s\",\"path\":\"%s\"}",
                         first ? "" : ",", entries[i].port, entries[i].pid,
                         (long)entries[i].last_seen, entries[i].name, entries[i].path);
        if (n < 0 || (size_t)n >= cap - used) break;
        used += n;
        first = 0;
    }
    if (cap - used > 2) {
        used += snprintf(out + used, cap - used, "}}");
    }
    return used;
}

static void serve(int fd, char *json, size_t len) {
    struct timeval rtv = { .tv_sec = 1, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
    char request[1024];
    ssize_t r = read(fd, request, sizeof(request) - 1);
    logf("%ld accept read=%zd head=%.24s\n", (long)time(NULL), r, r > 0 ? request : "");
    if (r < 0) return;
    char header[256];
    int hn = snprintf(header, sizeof(header),
                      "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                      "Content-Length: %zu\r\nConnection: close\r\n\r\n", len);
    if (write(fd, header, hn) != hn) return;
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = write(fd, json + sent, len - sent);
        if (w <= 0) break;
        sent += w;
    }
}

int main(void) {
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) return 1;
    int one = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(LISTEN_PORT);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) return 1;
    if (listen(listen_fd, 8) < 0) return 1;

    int push_fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in push_addr;
    memset(&push_addr, 0, sizeof(push_addr));
    push_addr.sin_family = AF_INET;
    push_addr.sin_port = htons(PUSH_PORT);
    push_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (push_fd < 0 || bind(push_fd, (struct sockaddr *)&push_addr, sizeof(push_addr)) < 0) {
        logf("udp bind failed errno=%d\n", errno);
    }

    char *json = malloc(4 * 1024 * 1024);
    if (!json) return 1;

    for (;;) {
        fd_set set;
        FD_ZERO(&set);
        FD_SET(listen_fd, &set);
        if (push_fd >= 0) FD_SET(push_fd, &set);
        int maxfd = listen_fd > push_fd ? listen_fd : push_fd;
        struct timeval tv = { .tv_sec = 0, .tv_usec = (suseconds_t)(SCAN_INTERVAL * 1000000) };
        int ready = select(maxfd + 1, &set, NULL, NULL, &tv);
        if (ready > 0 && push_fd >= 0 && FD_ISSET(push_fd, &set)) {
            char buf[64];
            ssize_t r = recv(push_fd, buf, sizeof(buf) - 1, 0);
            if (r > 0) {
                buf[r] = 0;
                int port = atoi(buf);
                if (port > 0 && port < 65536) scan_port(port, time(NULL));
            }
            continue;
        }
        if (ready > 0) {
            int fd = accept(listen_fd, NULL, NULL);
            if (fd >= 0) {
                time_t now = time(NULL);
                size_t len = build_json(json, 4 * 1024 * 1024, now);
                serve(fd, json, len);
                close(fd);
                scan(now);
                continue;
            }
        }
        time_t t = time(NULL);
        scan(t);
        logf("%ld scan entries=%d\n", (long)t, entry_count);
    }
}
