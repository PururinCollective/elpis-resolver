/*
 * conflict.c -- identify, and where elpis may, clear a port conflict.
 */
#include "elpis/conflict.h"
#include "elpis/log.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int elpis_systemd_present(void)
{
#if defined(__linux__)
    struct stat st;
    return stat("/run/systemd/system", &st) == 0 && S_ISDIR(st.st_mode);
#else
    return 0;
#endif
}

int elpis_resolvconf_kind(const char *path)
{
#if defined(__linux__)
    char link[512];
    ssize_t n;
    FILE *fp;
    char line[256];

    n = readlink(path, link, sizeof link - 1);
    if (n > 0) {
        link[n] = '\0';
        if (strstr(link, "systemd/resolve") != NULL)
            return ELPIS_RESOLVCONF_LINK;
    }
    /* Not a symlink, or pointing elsewhere: look for the stub address. */
    fp = fopen(path, "r");
    if (fp == NULL)
        return ELPIS_RESOLVCONF_OWN;
    while (fgets(line, sizeof line, fp) != NULL) {
        if (strncmp(line, "nameserver", 10) == 0 &&
            strstr(line, "127.0.0.53") != NULL) {
            fclose(fp);
            return ELPIS_RESOLVCONF_STUB;
        }
    }
    fclose(fp);
#else
    (void)path;
#endif
    return ELPIS_RESOLVCONF_OWN;
}

int elpis_resolved_running(void)
{
#if defined(__linux__)
    DIR *proc = opendir("/proc");
    struct dirent *de;
    int found = 0;

    if (proc == NULL)
        return 0;
    while (!found && (de = readdir(proc)) != NULL) {
        char path[64], comm[32];
        FILE *fp;

        if (!isdigit((unsigned char)de->d_name[0]))
            continue;
        snprintf(path, sizeof path, "/proc/%.20s/comm", de->d_name);
        fp = fopen(path, "r");
        if (fp == NULL)
            continue;
        /* "systemd-resolved" is cut to fifteen characters, as in find_owner(). */
        if (fgets(comm, sizeof comm, fp) != NULL &&
            strncmp(comm, "systemd-resolve", 15) == 0)
            found = 1;
        fclose(fp);
    }
    closedir(proc);
    return found;
#else
    return 0;
#endif
}

/*
 * /proc/net/{udp,tcp}[6] print the socket's local address as the raw __be32
 * words formatted with %08X.  Writing that value back out in native order
 * reproduces the original network-order bytes, so this works the same on
 * little- and big-endian hosts.
 */
static int parse_hex_addr(const char *hex, size_t hexlen, uint8_t *ip,
                          size_t iplen)
{
    size_t words = hexlen / 8;
    size_t w;

    if (hexlen != iplen * 2 || (hexlen % 8) != 0)
        return 0;
    for (w = 0; w < words; w++) {
        char buf[9];
        unsigned long v;
        char *end;

        memcpy(buf, hex + w * 8, 8);
        buf[8] = '\0';
        v = strtoul(buf, &end, 16);
        if (*end != '\0')
            return 0;
        {
            uint32_t n = (uint32_t)v;
            memcpy(ip + w * 4, &n, 4);
        }
    }
    return 1;
}

int elpis_conflict_parse_row(const char *line, int family,
                             elpis_addr_t *addr, unsigned long *inode)
{
    char laddr[40];
    unsigned lport = 0;
    const char *p, *colon;
    uint8_t ip[16];

    p = line;
    while (*p == ' ') p++;
    p = strchr(p, ':');                /* end of the "sl" column */
    if (p == NULL) return 0;
    p++;
    while (*p == ' ') p++;

    colon = strchr(p, ':');
    if (colon == NULL) return 0;
    if ((size_t)(colon - p) >= sizeof laddr) return 0;
    memcpy(laddr, p, (size_t)(colon - p));
    laddr[colon - p] = '\0';
    if (sscanf(colon + 1, "%4X", &lport) != 1) return 0;

    /*
     * Counting from the local port, the columns are:
     *   rem_address st tx:rx tr:when retrnsmt uid timeout inode
     * so the inode is eight tokens along.  Getting this off by one silently
     * yields the "ref" count instead, which never matches any socket.
     */
    {
        const char *q = colon + 1;
        int field = 0;
        while (*q && field < 8) {
            while (*q && *q != ' ') q++;
            while (*q == ' ') q++;
            field++;
        }
        if (sscanf(q, "%lu", inode) != 1)
            return 0;
    }

    memset(ip, 0, sizeof ip);
    if (family == AF_INET) {
        if (!parse_hex_addr(laddr, strlen(laddr), ip, 4)) return 0;
        elpis_addr_from4(addr, ip, (uint16_t)lport);
    } else {
        if (!parse_hex_addr(laddr, strlen(laddr), ip, 16)) return 0;
        elpis_addr_from6(addr, ip, (uint16_t)lport);
    }
    return 1;
}

typedef struct {
    unsigned long inode;
    elpis_addr_t  addr;
} listener_t;

int elpis_conflict_collides(const elpis_addr_t *bound, const elpis_addr_t *want)
{
    static const uint8_t zero16[16] = { 0 };

    if (elpis_addr_port(bound) != elpis_addr_port(want))
        return 0;
    if (elpis_addr_family(bound) != elpis_addr_family(want))
        return 0;

    /* A wildcard on either side covers the other. */
    if (elpis_addr_family(bound) == AF_INET) {
        const uint8_t *b = (const uint8_t *)&bound->u.v4.sin_addr;
        const uint8_t *w = (const uint8_t *)&want->u.v4.sin_addr;
        if (memcmp(b, zero16, 4) == 0 || memcmp(w, zero16, 4) == 0)
            return 1;
        return memcmp(b, w, 4) == 0;
    }
    {
        const uint8_t *b = (const uint8_t *)&bound->u.v6.sin6_addr;
        const uint8_t *w = (const uint8_t *)&want->u.v6.sin6_addr;
        if (memcmp(b, zero16, 16) == 0 || memcmp(w, zero16, 16) == 0)
            return 1;
        return memcmp(b, w, 16) == 0;
    }
}

/* Collect sockets from one /proc/net table that collide with `want`. */
#if defined(__linux__)

static unsigned scan_table(const char *path, int family, const elpis_addr_t *want,
                           listener_t *out, unsigned max, unsigned n)
{
    FILE *fp = fopen(path, "r");
    char line[512];

    if (fp == NULL)
        return n;
    if (fgets(line, sizeof line, fp) == NULL) {  /* header */
        fclose(fp);
        return n;
    }
    while (n < max && fgets(line, sizeof line, fp) != NULL) {
        unsigned long inode = 0;
        elpis_addr_t bound;

        if (!elpis_conflict_parse_row(line, family, &bound, &inode))
            continue;
        if (inode == 0)
            continue;
        if (!elpis_conflict_collides(&bound, want))
            continue;

        out[n].inode = inode;
        out[n].addr  = bound;
        n++;
    }
    fclose(fp);
    return n;
}

/* Map a socket inode back to the process holding it. */
static int find_owner(const listener_t *l, unsigned nl, elpis_conflict_t *out)
{
    DIR *proc = opendir("/proc");
    struct dirent *de;
    int found = 0;

    if (proc == NULL)
        return 0;
    while (!found && (de = readdir(proc)) != NULL) {
        char fdpath[64];
        DIR *fds;
        struct dirent *fe;
        long pid;
        char *end;

        if (!isdigit((unsigned char)de->d_name[0]))
            continue;
        pid = strtol(de->d_name, &end, 10);
        if (*end != '\0')
            continue;

        snprintf(fdpath, sizeof fdpath, "/proc/%ld/fd", pid);
        fds = opendir(fdpath);
        if (fds == NULL)
            continue;                  /* not ours and we are not root */

        while ((fe = readdir(fds)) != NULL) {
            char link[sizeof fdpath + 260], target[128];
            ssize_t n;
            unsigned long ino;
            unsigned k;

            if (!isdigit((unsigned char)fe->d_name[0]))
                continue;
            snprintf(link, sizeof link, "%s/%s", fdpath, fe->d_name);
            n = readlink(link, target, sizeof target - 1);
            if (n <= 0)
                continue;
            target[n] = '\0';
            if (sscanf(target, "socket:[%lu]", &ino) != 1)
                continue;
            for (k = 0; k < nl; k++) {
                if (l[k].inode != ino)
                    continue;
                out->pid  = pid;
                out->addr = l[k].addr;
                found = 1;
                break;
            }
            if (found)
                break;
        }
        closedir(fds);
    }
    closedir(proc);

    if (!found)
        return 0;

    /* comm is what the kernel shows, truncated to 15 characters. */
    {
        char path[64];
        FILE *fp;
        snprintf(path, sizeof path, "/proc/%ld/comm", out->pid);
        fp = fopen(path, "r");
        if (fp != NULL) {
            if (fgets(out->name, (int)sizeof out->name, fp) != NULL) {
                size_t l2 = strlen(out->name);
                while (l2 > 0 && (out->name[l2 - 1] == '\n' || out->name[l2 - 1] == '\r'))
                    out->name[--l2] = '\0';
            }
            fclose(fp);
        }
    }
    {
        char path[64];
        int fd;
        snprintf(path, sizeof path, "/proc/%ld/cmdline", out->pid);
        fd = open(path, O_RDONLY);
        if (fd >= 0) {
            ssize_t n = read(fd, out->cmdline, sizeof out->cmdline - 1);
            close(fd);
            if (n > 0) {
                ssize_t i;
                out->cmdline[n] = '\0';
                for (i = 0; i < n - 1; i++)
                    if (out->cmdline[i] == '\0')
                        out->cmdline[i] = ' ';
            }
        }
    }
    out->identified = 1;
    /*
     * "systemd-resolved" is sixteen characters and comm holds fifteen, so the
     * kernel reports "systemd-resolve".  Matching the full name would never
     * fire.
     */
    if (!strcmp(out->name, "systemd-resolve") ||
        !strcmp(out->name, "systemd-resolved"))
        out->is_resolved = 1;
    return 1;
}

#endif /* __linux__ */

int elpis_conflict_find(const elpis_addr_t *a, elpis_conflict_t *out)
{
    memset(out, 0, sizeof *out);
#if defined(__linux__)
    {
        listener_t l[64];
        unsigned n = 0;
        int is4 = (elpis_addr_family(a) == AF_INET);

        n = scan_table(is4 ? "/proc/net/udp" : "/proc/net/udp6",
                       elpis_addr_family(a), a, l, 64, n);
        if (n > 0)
            elpis_strlcpy(out->proto, "udp", sizeof out->proto);
        else {
            n = scan_table(is4 ? "/proc/net/tcp" : "/proc/net/tcp6",
                           elpis_addr_family(a), a, l, 64, n);
            if (n > 0)
                elpis_strlcpy(out->proto, "tcp", sizeof out->proto);
        }
        if (n == 0)
            return 0;

        out->found = 1;
        out->addr  = l[0].addr;
        (void)find_owner(l, n, out);
        return 1;
    }
#else
    (void)a;
    return 0;
#endif
}

/* ------------------------------------------------------------------ */

#if defined(__linux__)
/*
 * Run 'systemctl stop <unit>' and return its exit status, or -1 when it could
 * not be run at all.  No shell: nothing here is built from untrusted input,
 * and exec'ing one would be a needless way to get that wrong.
 */
static int systemctl_stop(const char *unit)
{
    pid_t pid;
    int status = -1;

    pid = fork();
    if (pid < 0) {
        elpis_error("fork: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO)
                close(devnull);
        }
        execlp("systemctl", "systemctl", "stop", unit, (char *)NULL);
        _exit(127);
    }
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
#endif

int elpis_stop_systemd_resolved(const elpis_addr_t *a, int stub_is_ours)
{
#if defined(__linux__)
    /*
     * systemd 258 and later socket-activate resolved's varlink interfaces.
     * Stopping only the service left these two listening, and the first
     * program to ask resolved anything -- nss-resolve, networkd, a 'resolvectl'
     * -- started it again, and it took port 53 back from under us.  Stop them
     * first, so nothing is left to wake it.  Older systemd has neither unit,
     * and systemctl says so with exit status 5 (not loaded): nothing to do.
     */
    static const char *const sockets[] = {
        "systemd-resolved-monitor.socket",
        "systemd-resolved-varlink.socket",
    };
    unsigned waited, s;
    int st;

    elpis_info("stopping systemd-resolved so the port can be bound cleanly");

    for (s = 0; s < sizeof sockets / sizeof sockets[0]; s++) {
        st = systemctl_stop(sockets[s]);
        if (st != 0 && st != 5)
            elpis_warn("'systemctl stop %s' failed (status %d); "
                       "systemd-resolved may be started again through it",
                       sockets[s], st);
    }

    st = systemctl_stop("systemd-resolved.service");
    if (st != 0) {
        elpis_error("'systemctl stop systemd-resolved' failed (status %d)", st);
        return ELPIS_ERR;
    }

    /* systemctl returns once the job is queued; wait for the port to clear. */
    for (waited = 0; waited < 50; waited++) {
        elpis_conflict_t c;
        struct timespec ts;

        if (!elpis_conflict_find(a, &c) || (c.identified && !c.is_resolved))
            break;
        ts.tv_sec = 0;
        ts.tv_nsec = 100 * 1000000L;
        nanosleep(&ts, NULL);
    }

    {
        elpis_conflict_t c;
        if (elpis_conflict_find(a, &c) && c.is_resolved) {
            elpis_error("systemd-resolved still holds the port after stopping");
            return ELPIS_ERR;
        }
    }

    elpis_info("systemd-resolved stopped");
    /*
     * When elpis answers on 127.0.0.53 itself -- 'listen: 127.0.0.53@53', or
     * the wildcard on port 53 -- a resolv.conf naming that address keeps
     * working, and saying it "is no longer listening" was wrong.  A link into
     * /run/systemd/resolve is another matter: only resolved writes there, so
     * after a reboot without it the link points at nothing.
     */
    switch (elpis_resolvconf_kind("/etc/resolv.conf")) {
    case ELPIS_RESOLVCONF_LINK:
        if (stub_is_ours) {
            elpis_warn("/etc/resolv.conf links into /run/systemd/resolve, "
                       "which only systemd-resolved writes: elpis answers on "
                       "127.0.0.53 now, but after a reboot the link points "
                       "at nothing");
            elpis_warn("  replace it with a file holding "
                       "'nameserver 127.0.0.53'");
            break;
        }
        /* fall through */
    case ELPIS_RESOLVCONF_STUB:
        if (stub_is_ours)
            break;
        elpis_warn("/etc/resolv.conf still points at the systemd-resolved "
                   "stub (127.0.0.53), which is no longer listening -- this "
                   "host cannot resolve names until you repoint it");
        elpis_warn("  e.g. 'nameserver 127.0.0.1' once elpis is listening, or "
                   "keep resolved's stub and run elpis on another port");
        break;
    default:
        break;
    }
    elpis_warn("systemd-resolved will come back on reboot, or as soon as "
               "anything asks for it; make it permanent with 'systemctl "
               "disable --now systemd-resolved && systemctl mask "
               "systemd-resolved'");
    return ELPIS_OK;
#else
    (void)a;
    return ELPIS_ERR;
#endif
}

/* ------------------------------------------------------------------ */

#if defined(__linux__)
static void sleep_ms(long ms)
{
    struct timespec ts;

    ts.tv_sec  = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

/*
 * Is `pid` still running?  A zombie is not: its descriptors, sockets
 * included, were closed when it exited, and it lingers only until its parent
 * reaps it -- which, for a daemon whose parent is init, may take a while.
 */
static int pid_running(long pid)
{
    char path[64], buf[512];
    const char *rp;
    ssize_t n;
    int fd;

    if (kill((pid_t)pid, 0) != 0 && errno == ESRCH)
        return 0;
    snprintf(path, sizeof path, "/proc/%ld/stat", pid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0)
        return 0;
    buf[n] = '\0';
    /* "pid (comm) S ...": comm may itself hold ')', so take the last one. */
    rp = strrchr(buf, ')');
    if (rp == NULL || rp[1] != ' ')
        return 1;
    return rp[2] != 'Z' && rp[2] != 'X';
}

/* Wait up to `ms` for `pid` to exit.  Returns 1 once it has. */
static int wait_exit(long pid, long ms)
{
    long t;

    for (t = 0; t < ms; t += 100) {
        if (!pid_running(pid))
            return 1;
        sleep_ms(100);
    }
    return !pid_running(pid);
}

/* SIGTERM, a few seconds' grace, then SIGKILL. */
static int stop_pid(long pid, const char *name)
{
    if (kill((pid_t)pid, SIGTERM) != 0) {
        if (errno == ESRCH)
            return ELPIS_OK;
        elpis_error("could not signal %s (pid %ld): %s", name, pid,
                    strerror(errno));
        return ELPIS_ERR;
    }
    if (wait_exit(pid, 5000))
        return ELPIS_OK;

    elpis_warn("%s (pid %ld) is still running 5 s after SIGTERM; sending "
               "SIGKILL", name, pid);
    if (kill((pid_t)pid, SIGKILL) != 0 && errno != ESRCH) {
        elpis_error("could not signal %s (pid %ld): %s", name, pid,
                    strerror(errno));
        return ELPIS_ERR;
    }
    if (wait_exit(pid, 2000))
        return ELPIS_OK;
    elpis_error("%s (pid %ld) did not exit even after SIGKILL", name, pid);
    return ELPIS_ERR;
}
#endif /* __linux__ */

int elpis_stop_port_owner(const elpis_addr_t *a, const elpis_conflict_t *k)
{
#if defined(__linux__)
    /*
     * More than one process can hold the port: a daemon that forks workers
     * after binding, or two daemons on different addresses that both collide
     * with a wildcard.  Stop each in turn until the port is clear, up to a
     * limit no real host reaches.
     */
    struct { long pid; char name[64]; } done[8];
    unsigned ndone = 0, j;
    elpis_conflict_t c = *k;
    char cb[80];

    for (;;) {
        if (!c.found) {
            /*
             * Clear.  A supervisor -- an inittab 'respawn' line, runit, s6,
             * OpenRC's supervise-daemon -- starts what it watches again
             * within a second or so.  Look once more after that, or elpis
             * would bind and then share the port with the new copy.
             */
            sleep_ms(1500);
            if (!elpis_conflict_find(a, &c))
                break;
            elpis_addr_str(&c.addr, cb, sizeof cb);
            if (c.identified)
                elpis_error("%s/%s is held again, by %s (pid %ld): "
                            "something starts it again as soon as it stops",
                            cb, c.proto[0] ? c.proto : "udp",
                            c.name[0] ? c.name : "a process", c.pid);
            else
                elpis_error("%s/%s is held again: something starts it again "
                            "as soon as it stops",
                            cb, c.proto[0] ? c.proto : "udp");
            elpis_error("  stop it through whatever supervises it (its init "
                        "script, sv, s6-svc, rc-service) and disable it there");
            return ELPIS_ERR;
        }

        elpis_addr_str(&c.addr, cb, sizeof cb);
        if (!c.identified) {
            elpis_error("something still holds %s/%s, and it cannot be named",
                        cb, c.proto[0] ? c.proto : "udp");
            return ELPIS_ERR;
        }
        /*
         * Never init, never ourselves, and never whatever started us: that
         * is a supervisor or a shell, and killing it would take elpis down
         * with it.
         */
        if (c.pid <= 1 || c.pid == (long)getpid() || c.pid == (long)getppid()) {
            elpis_error("%s (pid %ld) holds %s/%s, and elpis will not stop "
                        "it", c.name[0] ? c.name : "a process", c.pid, cb,
                        c.proto[0] ? c.proto : "udp");
            return ELPIS_ERR;
        }
        if (ndone == sizeof done / sizeof done[0]) {
            elpis_error("stopped %u processes and %s/%s is still held, now by "
                        "%s (pid %ld); something may be starting it again",
                        ndone, cb, c.proto[0] ? c.proto : "udp",
                        c.name[0] ? c.name : "a process", c.pid);
            return ELPIS_ERR;
        }
        done[ndone].pid = c.pid;
        elpis_strlcpy(done[ndone].name, c.name, sizeof done[ndone].name);
        ndone++;

        elpis_info("stopping %s (pid %ld) so the port can be bound cleanly",
                   c.name[0] ? c.name : "the process", c.pid);
        if (stop_pid(c.pid, c.name[0] ? c.name : "the process") != ELPIS_OK)
            return ELPIS_ERR;
        elpis_info("%s (pid %ld) stopped", c.name[0] ? c.name : "the process",
                   c.pid);

        if (!elpis_conflict_find(a, &c))
            c.found = 0;
    }

    for (j = 0; j < ndone; j++) {
        unsigned d;
        for (d = 0; d < j && strcmp(done[d].name, done[j].name) != 0; d++)
            ;
        if (d < j)
            continue;                  /* said once per name is enough */
        elpis_warn("%s will start again with the next boot, or whenever its "
                   "init script runs; to keep the port, disable it there",
                   done[j].name[0] ? done[j].name : "the process");
    }
    return ELPIS_OK;
#else
    (void)a;
    (void)k;
    return ELPIS_ERR;
#endif
}
