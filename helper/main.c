// FlameHelper：把「本地端口 → 发起进程」通过本机只读 HTTP 提供给 Flame。
//
// 以 root LaunchDaemon 运行，原因有二：
//  - 沙箱进程读不到别的进程（proc_pidinfo 返回 EPERM），必须由沙箱外 root 扫描；
//  - 非沙箱进程写 App Group 容器会被容器保护拒绝，因此通过 127.0.0.1 只读 HTTP 暴露。
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <netinet/in.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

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
/// /mapping 的序列化结果缓存：两次 scan 之间直接复用，避免每个请求重建整表 JSON。
static int mapping_json_dirty = 1;
static size_t mapping_json_len = 0;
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

static int is_relay_name(const char *name) {
    if (!name || !name[0]) return 0;
    return strcmp(name, "FlameNE") == 0
        || strcmp(name, "FlameHelper") == 0;
}

static int is_space_char(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/// 解析 `netstat -anv -p tcp|udp` 单行，同时覆盖 Skywalk 与 BSD socket。
static int parse_netstat_line(const char *line, int *out_port, int *out_pid,
                              char *out_name, size_t out_name_cap) {
    if (!line || !out_port || !out_pid || !out_name || out_name_cap == 0) return 0;
    const char *p = line;
    while (*p && is_space_char(*p)) p++;

    int is_tcp = 0;
    if (strncmp(p, "tcp4", 4) == 0 || strncmp(p, "tcp6", 4) == 0) {
        is_tcp = 1;
    } else if (strncmp(p, "udp4", 4) == 0 || strncmp(p, "udp6", 4) == 0) {
        is_tcp = 0;
    } else {
        return 0;
    }

    // 跳过第 0..2 列（Proto / Recv-Q / Send-Q），第 3 列是 Local Address。
    const char *local_start = NULL;
    const char *local_end = NULL;
    int col_idx = 0;
    int target_after_shiwat = is_tcp ? 10 : 9;
    const char *shiwat_end = NULL;

    while (*p) {
        while (*p && is_space_char(*p)) p++;
        if (!*p) break;
        const char *tok_start = p;
        while (*p && !is_space_char(*p)) p++;
        const char *tok_end = p;
        if (col_idx == 3) {
            local_start = tok_start;
            local_end = tok_end;
        }
        col_idx++;
        if (col_idx == target_after_shiwat) {
            shiwat_end = tok_end;
            break;
        }
    }
    if (!local_start || !shiwat_end) return 0;

    // Local Address 形如 `10.0.0.3.63165` 或 `fe80::1.65532`，末段 '.' 后即端口。
    const char *last_dot = NULL;
    for (const char *q = local_end; q > local_start; q--) {
        if (*(q - 1) == '.') {
            last_dot = q - 1;
            break;
        }
    }
    if (!last_dot || last_dot + 1 >= local_end) return 0;
    if (*(last_dot + 1) == '*') return 0;
    int port = 0;
    for (const char *q = last_dot + 1; q < local_end; q++) {
        if (*q < '0' || *q > '9') return 0;
        port = port * 10 + (*q - '0');
        if (port >= 65536) return 0;
    }
    if (port <= 0) return 0;

    // 从行尾跳过 8 个固定统计列，定位 `<process_name>:<pid>` 结尾。
    const char *end = line + strlen(line);
    while (end > shiwat_end && is_space_char(*(end - 1))) end--;
    for (int i = 0; i < 8; i++) {
        while (end > shiwat_end && !is_space_char(*(end - 1))) end--;
        while (end > shiwat_end && is_space_char(*(end - 1))) end--;
    }
    if (end <= shiwat_end) return 0;

    const char *colon = NULL;
    for (const char *q = end; q > shiwat_end; q--) {
        if (*(q - 1) == ':') {
            colon = q - 1;
            break;
        }
        if (is_space_char(*(q - 1))) return 0;
    }
    if (!colon || colon + 1 >= end) return 0;

    int pid = 0;
    for (const char *q = colon + 1; q < end; q++) {
        if (*q < '0' || *q > '9') return 0;
        pid = pid * 10 + (*q - '0');
    }
    if (pid <= 0) return 0;

    const char *name_start = shiwat_end;
    while (name_start < colon && is_space_char(*name_start)) name_start++;
    size_t nlen = (size_t)(colon - name_start);
    if (nlen >= out_name_cap) nlen = out_name_cap - 1;
    if (nlen > 0) memcpy(out_name, name_start, nlen);
    out_name[nlen] = '\0';

    *out_port = port;
    *out_pid = pid;
    return 1;
}

static pid_t resolve_responsible_app_pid(pid_t pid, const char *exe) {
    if (pid <= 1 || !exe || exe[0] == '\0') return pid;
    if (strstr(exe, ".app/") != NULL) return pid;
    if (strstr(exe, ".xpc/") == NULL
        && strstr(exe, "/System/Library/Frameworks/") == NULL
        && strstr(exe, "/System/Library/PrivateFrameworks/") == NULL) {
        return pid;
    }

    typedef pid_t (*resp_fn_t)(pid_t);
    static resp_fn_t fn = NULL;
    static int looked_up = 0;
    if (!looked_up) {
        looked_up = 1;
        fn = (resp_fn_t)dlsym(RTLD_DEFAULT, "responsibility_get_pid_responsible_for_pid");
    }
    if (!fn) return pid;

    pid_t rpid = fn(pid);
    if (rpid <= 1 || rpid == pid) return pid;

    char rpath[PROC_PIDPATHINFO_MAXSIZE];
    rpath[0] = '\0';
    proc_pidpath(rpid, rpath, sizeof(rpath));
    if (rpath[0] == '\0' || strstr(rpath, ".app/") == NULL) return pid;
    const char *slash = strrchr(rpath, '/');
    const char *rname = slash ? slash + 1 : rpath;
    if (is_relay_name(rname)) return pid;
    return rpid;
}

static void scan_netstat_proto(const char *proto, time_t now) {
    pid_t self_pid = getpid();
    int pipefd[2];
    if (pipe(pipefd) != 0) return;

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, pipefd[0]);
    posix_spawn_file_actions_addclose(&actions, pipefd[1]);

    char *const argv[] = {
        "/usr/sbin/netstat",
        "-anv",
        "-p",
        (char *)proto,
        NULL
    };
    pid_t child = -1;
    int rc = posix_spawn(&child, "/usr/sbin/netstat", &actions, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(pipefd[1]);
    if (rc != 0 || child <= 0) {
        close(pipefd[0]);
        return;
    }

    FILE *fp = fdopen(pipefd[0], "r");
    if (!fp) {
        close(pipefd[0]);
        waitpid(child, NULL, 0);
        return;
    }
    char line[1024];
    while (fgets(line, sizeof(line), fp)) {
        int port = 0;
        int pid = 0;
        char netstat_name[256];
        if (!parse_netstat_line(line, &port, &pid, netstat_name, sizeof(netstat_name))) continue;
        if (pid <= 0 || pid == self_pid || is_relay_name(netstat_name)) continue;

        char exe[PROC_PIDPATHINFO_MAXSIZE];
        exe[0] = '\0';
        proc_pidpath(pid, exe, sizeof(exe));

        pid_t eff_pid = resolve_responsible_app_pid((pid_t)pid, exe);
        if (eff_pid != (pid_t)pid) {
            exe[0] = '\0';
            proc_pidpath(eff_pid, exe, sizeof(exe));
            pid = (int)eff_pid;
        }

        char resolved_name[256];
        resolved_name[0] = '\0';
        if (exe[0] != '\0') {
            const char *slash = strrchr(exe, '/');
            snprintf(resolved_name, sizeof(resolved_name), "%s", slash ? slash + 1 : exe);
        } else if (netstat_name[0] != '\0') {
            snprintf(resolved_name, sizeof(resolved_name), "%s", netstat_name);
        } else {
            proc_name(pid, resolved_name, sizeof(resolved_name));
        }

        if (is_relay_name(resolved_name)) continue;
        if (resolved_name[0] == '\0' && exe[0] == '\0') continue;
        upsert(port, pid, resolved_name, exe, now);
    }
    fclose(fp);
    waitpid(child, NULL, 0);
}

static void scan(time_t now) {
    // 直接 posix_spawn netstat -anv（约 4ms 覆盖全部 Skywalk + BSD TCP/UDP 连接，省去 /bin/sh 开销）。
    scan_netstat_proto("tcp", now);
    scan_netstat_proto("udp", now);
}

static void write_all(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = write(fd, buf + sent, len - sent);
        if (w <= 0) break;
        sent += (size_t)w;
    }
}

static void serve_response(int fd, const char *json, size_t len, int status) {
    char header[256];
    const char *reason = status == 200 ? "OK" : (status == 404 ? "Not Found" : "Bad Request");
    int hn = snprintf(header, sizeof(header),
                      "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\n"
                      "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                      status, reason, len);
    if (hn <= 0 || (size_t)hn >= sizeof(header)) return;
    write_all(fd, header, (size_t)hn);
    if (len > 0) write_all(fd, json, len);
}

static size_t build_port_json(char *out, size_t cap, int port, time_t now) {
    if (!out || cap < 32) return 0;
    ensure_index();
    int slot = (port > 0 && port < 65536) ? port_index[port] : -1;
    if (slot < 0 || now - entries[slot].last_seen > HISTORY_SECONDS) {
        out[0] = '{';
        out[1] = '}';
        out[2] = '\0';
        return 2;
    }
    int head_n = snprintf(out, cap, "{\"updatedAt\":%ld,\"port\":%d,\"pid\":%d,"
                         "\"lastSeen\":%ld,\"name\":\"",
                         (long)now, entries[slot].port, entries[slot].pid,
                         (long)entries[slot].last_seen);
    if (head_n < 0 || (size_t)head_n >= cap - 3) return 0;
    size_t used = (size_t)head_n;
    used = append_json_escaped(out, cap - 3, used, entries[slot].name);
    used = append_raw(out, cap - 3, used, "\",\"path\":\"", 10);
    used = append_json_escaped(out, cap - 3, used, entries[slot].path);
    used = append_raw(out, cap - 3, used, "\"}", 2);
    if (used >= cap - 3) return 0;
    out[used] = '\0';
    return used;
}

/// 单连接处理：支持 `GET /mapping` 全表与 `GET /mapping?port=NNNN` 单端口查询。
/// 单端口查询让 NE 在冷端口上只取一条记录，不必每次拉 98 KB 全表。
static void handle_connection(int fd, char *json, size_t cap, time_t now) {
    struct timeval rtv = { .tv_sec = 1, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
    char request[1024];
    ssize_t r = read(fd, request, sizeof(request) - 1);
    if (r <= 0) return;
    request[r] = '\0';

    if (strncmp(request, "GET ", 4) != 0) {
        serve_response(fd, NULL, 0, 404);
        return;
    }
    const char *path = request + 4;
    const char *end = strchr(path, ' ');
    size_t path_len = end ? (size_t)(end - path) : strlen(path);
    if (path_len < 8 || strncmp(path, "/mapping", 8) != 0
        || (path_len > 8 && path[8] != '?')) {
        serve_response(fd, NULL, 0, 404);
        return;
    }

    const char *query = NULL;
    for (size_t i = 8; i < path_len; i++) {
        if (path[i] == '?') { query = path + i; break; }
    }
    if (query && strncmp(query, "?port=", 6) == 0) {
        int port = atoi(query + 6);
        size_t len = build_port_json(json, cap, port, now);
        if (len == 0) {
            serve_response(fd, NULL, 0, 404);
            return;
        }
        serve_response(fd, json, len, 200);
        return;
    }

    if (mapping_json_dirty) {
        mapping_json_len = build_json(json, cap, now);
        mapping_json_dirty = 0;
    }
    serve_response(fd, json, mapping_json_len, 200);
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
        } else {
            int pflags = fcntl(push_fd, F_GETFL, 0);
            if (pflags >= 0) fcntl(push_fd, F_SETFL, pflags | O_NONBLOCK);
        }
    }

    char *json = malloc(4 * 1024 * 1024);
    if (!json) return 1;

    time_t last_scan = time(NULL);
    struct timeval last_push_scan = { 0, 0 };
    int pending_rescan = 0;
    scan(last_scan);
    mapping_json_dirty = 1;

    for (;;) {
        fd_set set;
        FD_ZERO(&set);
        FD_SET(listen_fd, &set);
        if (push_fd >= 0) FD_SET(push_fd, &set);
        int maxfd = listen_fd > push_fd ? listen_fd : push_fd;
        struct timeval tv = pending_rescan
            ? (struct timeval){ .tv_sec = 0, .tv_usec = 10000 }
            : (struct timeval){ .tv_sec = SCAN_INTERVAL_SEC, .tv_usec = 0 };
        int ready = select(maxfd + 1, &set, NULL, NULL, &tv);

        time_t now = time(NULL);
        struct timeval tv_now;
        gettimeofday(&tv_now, NULL);
        long elapsed_ms = (tv_now.tv_sec - last_push_scan.tv_sec) * 1000L
                        + (tv_now.tv_usec - last_push_scan.tv_usec) / 1000L;

        if (ready > 0 && push_fd >= 0 && FD_ISSET(push_fd, &set)) {
            int need_scan = 0;
            ensure_index();
            for (int k = 0; k < 256; k++) {
                char buf[64];
                ssize_t r = recv(push_fd, buf, sizeof(buf) - 1, 0);
                if (r <= 0) break;
                buf[r] = '\0';
                int port = atoi(buf);
                if (port > 0 && port < 65536) {
                    int slot = port_index[port];
                    if (slot < 0 || now - entries[slot].last_seen > 2) {
                        need_scan = 1;
                    }
                }
            }
            if (need_scan) {
                if (elapsed_ms >= 5) {
                    last_push_scan = tv_now;
                    last_scan = now;
                    pending_rescan = 0;
                    scan(now);
                    mapping_json_dirty = 1;
                    elapsed_ms = 0;
                } else {
                    pending_rescan = 1;
                }
            }
        }
        if (ready > 0 && FD_ISSET(listen_fd, &set)) {
            int fd = accept(listen_fd, NULL, NULL);
            if (fd >= 0) {
                handle_connection(fd, json, 4 * 1024 * 1024, now);
                close(fd);
            }
        }
        if ((pending_rescan && elapsed_ms >= 5) || (now - last_scan >= SCAN_INTERVAL_SEC)) {
            last_push_scan = tv_now;
            last_scan = now;
            pending_rescan = 0;
            scan(now);
            mapping_json_dirty = 1;
        }
    }
}
