// FlameHelper：把「本地端口 → 发起进程」写进 App Group 容器的 mapping.json。
//
// 必须运行在沙箱之外（由 launchd 拉起），否则 proc_pidinfo 对其他进程
// 一律返回 EPERM。只读本机 socket 表，不需要任何特权。
#include <libproc.h>
#include <sys/proc_info.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <time.h>

static void write_snapshot(const char *path) {
    char tmp[1200];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    fprintf(f, "{\"updatedAt\":%ld,\"ports\":{", (long)time(NULL));
    int first = 1;

    int size = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (size <= 0) { fclose(f); return; }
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
            if (!first) fprintf(f, ",");
            first = 0;
            fprintf(f, "\"%d\":{\"pid\":%d,\"name\":\"%s\",\"path\":\"%s\"}", lport, pid, name, exe);
        }
        free(fds);
    }
    free(pids);
    fprintf(f, "}}");
    fclose(f);
    rename(tmp, path);
}

int main(void) {
    const char *home = getenv("HOME");
    if (!home) return 1;
    char path[1024];
    snprintf(path, sizeof(path),
             "%s/Library/Group Containers/KLU8GF65GP.com.alick.flame/mapping.json", home);
    for (;;) {
        write_snapshot(path);
        sleep(2);
    }
}
