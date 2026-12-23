#ifndef CTR_NATIVE_H
#define CTR_NATIVE_H
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <sched.h>
#include <seccomp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include <linux/capability.h>

#define CTRN_MAX 4096
static char *ctrn_argv[CTRN_MAX], *ctrn_envv[CTRN_MAX], *ctrn_rules[CTRN_MAX];
static int ctrn_argc, ctrn_envc, ctrn_rulec, ctrn_default_deny;

static void ctrn_reset(void) { ctrn_argc = ctrn_envc = ctrn_rulec = ctrn_default_deny = 0; }
static void ctrn_push(char **v, int *n, const char *s) {
    if (*n < CTRN_MAX - 1) { v[(*n)++] = strdup(s); v[*n] = NULL; }
}
static void ctrn_arg(const char *s) { ctrn_push(ctrn_argv, &ctrn_argc, s); }
static void ctrn_env(const char *s) { ctrn_push(ctrn_envv, &ctrn_envc, s); }
static void ctrn_rule(const char *s) { ctrn_push(ctrn_rules, &ctrn_rulec, s); }
static void ctrn_set_default_deny(long long v) { ctrn_default_deny = (int)v; }

/* ── seccomp ─────────────────────────────────────────────────────────────── */

/* Loads the collected rules. A rule is a syscall name; with default-allow it is
 * denied (EPERM), with default-deny it is allowed. Returns 0 on success. */
static int ctrn_seccomp_apply(int set_nnp) {
    if (ctrn_rulec == 0 && !ctrn_default_deny) return 0;
    uint32_t def = ctrn_default_deny ? SCMP_ACT_ERRNO(EPERM) : SCMP_ACT_ALLOW;
    uint32_t act = ctrn_default_deny ? SCMP_ACT_ALLOW : SCMP_ACT_ERRNO(EPERM);
    scmp_filter_ctx ctx = seccomp_init(def);
    if (!ctx) return -1;
    int rc = seccomp_attr_set(ctx, SCMP_FLTATR_CTL_NNP, set_nnp ? 1 : 0);
    for (int i = 0; rc == 0 && i < ctrn_rulec; i++) {
        int nr = seccomp_syscall_resolve_name(ctrn_rules[i]);
        if (nr == __NR_SCMP_ERROR) continue; /* unknown on this kernel/arch */
        /* clone3 hides its flags from BPF: answer ENOSYS so libc uses clone */
        uint32_t a = act;
        if (!ctrn_default_deny && strcmp(ctrn_rules[i], "clone3") == 0) a = SCMP_ACT_ERRNO(ENOSYS);
        int r = seccomp_rule_add(ctx, a, nr, 0);
        if (r != 0 && r != -EDOM && r != -EEXIST && r != -EACCES) rc = r;
        if (!ctrn_default_deny && strcmp(ctrn_rules[i], "unshare") == 0)
            seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(clone), 1,
                             SCMP_A0(SCMP_CMP_MASKED_EQ, CLONE_NEWUSER, CLONE_NEWUSER));
    }
    if (rc == 0) rc = seccomp_load(ctx);
    seccomp_release(ctx);
    return rc;
}

/* ── privileges ──────────────────────────────────────────────────────────── */

/* mask: bit N = keep capability N. privileged: keep everything. */
static int ctrn_drop(long long uid, long long gid, long long mask, int privileged, int nnp) {
    if (!privileged) {
        for (int c = 0; c <= 63; c++) {
            if (mask & (1ULL << c)) continue;
            if (prctl(PR_CAPBSET_READ, c, 0, 0, 0) < 0) break;
            if (prctl(PR_CAPBSET_DROP, c, 0, 0, 0) != 0) return -1;
        }
        struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
        struct __user_cap_data_struct d[2];
        if (syscall(SYS_capget, &h, d) != 0) return -1;
        d[0].inheritable = d[1].inheritable = 0;
        if (syscall(SYS_capset, &h, d) != 0) return -1;
    }
    if (setgroups(0, NULL) != 0 && errno != EPERM) return -1;
    if (setresgid(gid, gid, gid) != 0) return -1;
    if (setresuid(uid, uid, uid) != 0) return -1;
    if (nnp && prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    return 0;
}

static void ctrn_exec_final(const char *cwd, long long uid, long long gid, long long mask, int privileged) {
    if (chdir(cwd) != 0) { if (chdir("/") != 0) _exit(126); }
    if (ctrn_drop(uid, gid, mask, privileged, !privileged) != 0) { perror("container: cannot drop privileges"); _exit(126); }
    if (!privileged && ctrn_seccomp_apply(1) != 0) { fputs("container: cannot load the seccomp filter\n", stderr); _exit(126); }
    execvpe(ctrn_argv[0], ctrn_argv, ctrn_envv);
    /* execvpe searches the caller's PATH; retry with the container's */
    for (int i = 0; i < ctrn_envc && !strchr(ctrn_argv[0], '/'); i++) {
        if (strncmp(ctrn_envv[i], "PATH=", 5) != 0) continue;
        setenv("PATH", ctrn_envv[i] + 5, 1);
        execvpe(ctrn_argv[0], ctrn_argv, ctrn_envv);
    }
    perror(ctrn_argv[0]);
    _exit(127);
}

/* PID 1 of a container: build the root file system with `setup` (a shell
 * script that ends in pivot_root), then become the requested command. */
static int ctrn_init(const char *ready, const char *setup, const char *cwd, long long uid, long long gid,
                     long long mask, int privileged, int tty) {
    int rfd = open(ready, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    int st = system(setup);
    if (st != 0) { fputs("container: could not set up the root filesystem\n", stderr); return 126; }
    if (rfd >= 0) { if (write(rfd, "1\n", 2) != 2) perror("ready"); close(rfd); }
    if (tty) { setsid(); ioctl(0, TIOCSCTTY, 1); }
    ctrn_exec_final(cwd, uid, gid, mask, privileged);
    return 126;
}

/* ── PTY relay ───────────────────────────────────────────────────────────── */

static volatile sig_atomic_t ctrn_winch = 1;
static void ctrn_on_winch(int s) { (void)s; ctrn_winch = 1; }

static int ctrn_code(int st) {
    return WIFEXITED(st) ? WEXITSTATUS(st) : WIFSIGNALED(st) ? 128 + WTERMSIG(st) : 1;
}

/* Forks. In the child returns -1 with a new PTY as stdio; the parent relays
 * between the PTY and its own terminal and returns the child's exit code. */
static int ctrn_pty_m = -1;
static pid_t ctrn_pty_pid;

static int ctrn_pty_relay(void);
static int ctrn_pty_open(void) {
    int m = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (m < 0 || grantpt(m) != 0 || unlockpt(m) != 0) { perror("openpt"); return 1; }
    const char *name = ptsname(m);
    int slave = name ? open(name, O_RDWR | O_NOCTTY) : -1;
    if (slave < 0) { perror("pty"); close(m); return 1; }
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 1; }
    if (pid == 0) {
        close(m);
        setsid();
        ioctl(slave, TIOCSCTTY, 0);
        dup2(slave, 0); dup2(slave, 1); dup2(slave, 2);
        if (slave > 2) close(slave);
        return -1;
    }
    close(slave);
    ctrn_pty_m = m;
    ctrn_pty_pid = pid;
    return 0;
}

static int ctrn_pty_relay(void) {
    int m = ctrn_pty_m;
    pid_t pid = ctrn_pty_pid;
    if (m < 0) return 1;
    struct termios old, raw;
    int is_tty = tcgetattr(0, &old) == 0;
    if (is_tty) { raw = old; cfmakeraw(&raw); tcsetattr(0, TCSANOW, &raw); }
    struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = ctrn_on_winch;
    sigaction(SIGWINCH, &sa, NULL);
    struct pollfd p[2] = { { 0, POLLIN, 0 }, { m, POLLIN, 0 } };
    char buf[4096];
    int st = 0, done = 0;
    while (!done) {
        if (ctrn_winch) {
            struct winsize ws;
            ctrn_winch = 0;
            if (ioctl(0, TIOCGWINSZ, &ws) == 0) ioctl(m, TIOCSWINSZ, &ws);
        }
        int n = poll(p, 2, 100);
        if (n > 0 && (p[0].revents & (POLLIN | POLLHUP))) {
            ssize_t r = read(0, buf, sizeof buf);
            if (r > 0) { if (write(m, buf, r) < 0) p[0].fd = -1; }
            else p[0].fd = -1;
        }
        if (n > 0 && (p[1].revents & (POLLIN | POLLHUP))) {
            ssize_t r = read(m, buf, sizeof buf);
            if (r > 0) { if (write(1, buf, r) < 0) break; continue; }
        }
        if (waitpid(pid, &st, WNOHANG) == pid) done = 1;
    }
    fcntl(m, F_SETFL, O_NONBLOCK);
    for (ssize_t r; (r = read(m, buf, sizeof buf)) > 0;) if (write(1, buf, r) < 0) break;
    if (is_tty) tcsetattr(0, TCSANOW, &old);
    close(m);
    return ctrn_code(st);
}

/* -1 in the child (PTY as stdio), 0 in the parent, 1 on error */
static int ctrn_pty_fork(void) { return ctrn_pty_open(); }

static int ctrn_pty_start(const char *cmd) {
    int rc = ctrn_pty_open();
    if (rc != -1) return rc;
    execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
    _exit(127);
}

/* ── exec into a running container ───────────────────────────────────────── */

/* cgroups: newline separated cgroup directories to join. */
static int ctrn_enter(long long target, const char *cgroups, const char *cwd, long long uid,
                      long long gid, long long mask, int privileged, int tty) {
    if (tty) { int rc = ctrn_pty_fork(); if (rc == 0) return ctrn_pty_relay(); if (rc != -1) return rc; }
    pid_t outer = fork();
    if (outer < 0) return 1;
    if (outer == 0) {
        char path[4200], *list = strdup(cgroups), *save = NULL;
        for (char *g = strtok_r(list, "\n", &save); g; g = strtok_r(NULL, "\n", &save)) {
            snprintf(path, sizeof path, "%s/cgroup.procs", g);
            int fd = open(path, O_WRONLY);
            if (fd >= 0) { dprintf(fd, "%d", getpid()); close(fd); }
        }
        static const char *ns[] = { "user", "ipc", "uts", "net", "pid", "mnt" };
        int fds[6];
        for (int i = 0; i < 6; i++) {
            struct stat a, b;
            char self[64];
            snprintf(path, sizeof path, "/proc/%lld/ns/%s", target, ns[i]);
            snprintf(self, sizeof self, "/proc/self/ns/%s", ns[i]);
            fds[i] = -1;
            if (stat(path, &a) == 0 && stat(self, &b) == 0 && a.st_ino != b.st_ino)
                fds[i] = open(path, O_RDONLY | O_CLOEXEC);
        }
        snprintf(path, sizeof path, "/proc/%lld/root", target);
        int root = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (root < 0) { perror(path); _exit(126); }
        for (int i = 0; i < 6; i++)
            if (fds[i] >= 0 && setns(fds[i], 0) != 0) { perror("setns"); _exit(126); }
        if (fchdir(root) != 0 || chroot(".") != 0) { perror("chroot"); _exit(126); }
        pid_t inner = fork(); /* only children enter the PID namespace */
        if (inner < 0) _exit(126);
        if (inner == 0) ctrn_exec_final(cwd, uid, gid, mask, privileged);
        int st = 0;
        while (waitpid(inner, &st, 0) < 0 && errno == EINTR) {}
        _exit(ctrn_code(st));
    }
    int st = 0;
    while (waitpid(outer, &st, 0) < 0 && errno == EINTR) {}
    if (tty) _exit(ctrn_code(st));
    return ctrn_code(st);
}

/* ── files, processes, stdin ─────────────────────────────────────────────── */

static long long ctrn_lock(const char *path) {
    int fd = open(path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    while (flock(fd, LOCK_EX) != 0)
        if (errno != EINTR) { close(fd); return -1; }
    return fd;
}
static void ctrn_unlock(long long fd) { if (fd >= 0) close((int)fd); }

/* start time of a process (field 22 of /proc/<pid>/stat), 0 if it is gone */
static long long ctrn_starttime(long long pid) {
    char path[64], buf[1024];
    snprintf(path, sizeof path, "/proc/%lld/stat", pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    char *p = strrchr(buf, ')');
    if (!p) return 0;
    long long v = 0;
    int field = 2;
    for (char *t = strtok(p + 1, " "); t; t = strtok(NULL, " "))
        if (++field == 22) { v = atoll(t); break; }
    return v;
}

static const char *ctrn_self(void) {
    static char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof buf - 1);
    buf[n > 0 ? n : 0] = 0;
    return buf;
}

/* unbuffered, so that line and body reads can be mixed on a socket */
static const char *ctrn_read_line(void) {
    static char buf[8192];
    size_t n = 0;
    char c;
    while (n < sizeof buf - 1 && read(0, &c, 1) == 1 && c != '\n') buf[n++] = c;
    if (n && buf[n - 1] == '\r') n--;
    buf[n] = 0;
    return buf;
}
static const char *ctrn_read_n(long long len) {
    static char buf[65537];
    size_t want = len < 0 ? 0 : len > 65536 ? 65536 : (size_t)len, n = 0;
    while (n < want) {
        ssize_t r = read(0, buf + n, want - n);
        if (r <= 0) break;
        n += r;
    }
    buf[n] = 0;
    return buf;
}
#endif
