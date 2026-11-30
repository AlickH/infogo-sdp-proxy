// FlameHelper：把「本地端口 → 发起进程」写进 App Group 容器的 mapping.json。
//
// 必须运行在沙箱之外（由 launchd 拉起），否则 proc_pidinfo 对其他进程
// 一律返回 EPERM。只读本机 socket 表，不需要任何特权。
//
// 连接往往比扫描间隔短，所以这里保留一段"最近见过"的历史：端口消失后
// 仍能在一段时间内回答"这个端口当时属于谁"。
#include <libproc.h>
#include <sys/proc_info.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <time.h>
#include <pwd.h>

#define MAX_ENTRIES 8192
#define HISTORY_SECONDS 900
#define SCAN_INTERVAL 1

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
            if (sfi.psi.soi_kind != SOCKINFO_TCP) continue;
            int lport = ntohs(sfi.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport);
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

static void write_snapshot(const char *path, time_t now) {
    char tmp[1200];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    fprintf(f, "{\"updatedAt\":%ld,\"ports\":{", (long)now);
    int first = 1;
    for (int i = 0; i < entry_count; i++) {
        if (now - entries[i].last_seen > HISTORY_SECONDS) continue;
        if (!first) fprintf(f, ",");
        first = 0;
        fprintf(f, "\"%d\":{\"pid\":%d,\"lastSeen\":%ld,\"name\":\"%s\",\"path\":\"%s\"}",
                entries[i].port, entries[i].pid, (long)entries[i].last_seen,
                entries[i].name, entries[i].path);
    }
    fprintf(f, "}}");
    fclose(f);
    rename(tmp, path);
}

static void note(const char *message) {
    struct passwd *pw = getpwuid(getuid());
    if (!pw) return;
    char path[1024];
    snprintf(path, sizeof(path),
             "%s/Library/Group Containers/KLU8GF65GP.com.alick.flame/helper.log", pw->pw_dir);
    FILE *f = fopen(path, "a");
    if (!f) return;
    fprintf(f, "%ld %s\n", (long)time(NULL), message);
    fclose(f);
}

int main(void) {
    struct passwd *pw = getpwuid(getuid());
    const char *home = pw ? pw->pw_dir : getenv("HOME");
    if (!home) return 1;
    note("start");
    char path[1024];
    snprintf(path, sizeof(path),
             "%s/Library/Group Containers/KLU8GF65GP.com.alick.flame/mapping.json", home);
    for (;;) {
        time_t now = time(NULL);
        scan(now);
        write_snapshot(path, now);
        sleep(SCAN_INTERVAL);
    }
}
