/*
 * poold.c - POOL Protocol daemon
 *
 * Starts the POOL listener and keeps the module active.
 * Usage: poold <port>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>

/* pool.h pulls in <sys/ioctl.h> on POSIX and leaves it out on _WIN32, where
 * MinGW has no such header and linux/pool.h's own guard skips it too. The
 * daemon must not include it unguarded or the build breaks on Windows. */
#include "pool.h"
#include "../common/pool_integrity.h"
/* ENOKEY is a glibc errno; MinGW's errno.h has no such name, and the daemon
 * branches on it to tell "no identity loaded" apart from a real failure. The
 * other tools (pool_bridge, pool_relay, pool_vault) already include this for
 * the same reason. It also supplies pool_dev_ioctl(), the portable wrapper
 * every sibling tool uses instead of raw ioctl(). */
#include "../common/pool_win_compat.h"

static int pool_fd = -1;
static volatile int running = 1;

/*
 * SIGHUP's number.
 *
 * MinGW's <signal.h> hides the whole POSIX signal set — SIGHUP, SIGQUIT,
 * SIGPIPE and the rest — behind `#ifdef _POSIX`, and nothing in this build
 * defines _POSIX; the mingw64 tree's own headers set only _POSIX_THREADS and
 * friends. So `signal(SIGHUP, ...)` does not compile there, while it does on
 * the glibc the package is actually built against. SIGINT and SIGTERM are the
 * two the non-POSIX block does define, which is why the two existing handlers
 * never showed this.
 *
 * Enumerating the value here rather than adding -D_POSIX to the Makefile: the
 * number is fixed by POSIX, so there is nothing to configure, and a -D would
 * be a build flag standing in for a language question. `#ifndef` keeps the
 * platform's own definition authoritative wherever it exists — on glibc this
 * block is skipped entirely. */
#ifndef SIGHUP
#define SIGHUP 1
#endif

static void sighandler(int sig)
{
    (void)sig;
    running = 0;
}

/* SIGHUP. poold.service runs `ExecReload=/bin/kill -HUP $MAINPID`, and before
 * this handler existed poold installed none: SIGHUP's default disposition
 * terminated the process, Restart=on-failure started a new one, and
 * `systemctl reload poold` was silently a restart that lost the PID and any
 * in-flight state.
 *
 * It must not clear `running`, so this is a separate handler rather than a case
 * folded into sighandler(): there `running` means "leave the loop", which is
 * shutdown, and reload is not one.
 *
 * X1: there is nothing to re-read. The man page claimed /etc/pool/poold.conf
 * and the binary never opened one, and the audit's ruling was to make the docs
 * match the implementation rather than grow the implementation to suit them —
 * so no config file is introduced here. The honest behaviour is the observable
 * one: the loop notices the signal and says so in the journal, which is what
 * turns a reload from invisible-or-fatal into visible-and-harmless.
 *
 * A flag rather than a counter: the loop prints on the way past, so nothing
 * accumulates and a lost update costs at most a repeated line.
 *
 * `sig_atomic_t` is what <signal.h> offers for a variable shared between a
 * handler and the code the handler interrupts; it is an integer type by
 * definition, so a plain assignment to it is one store. `volatile` alone would
 * do here too, but this is the idiom the type exists for. */
static volatile sig_atomic_t sighup_pending;

static void sighup_handler(int sig)
{
    (void)sig;
    sighup_pending = 1;
}

/* The port argument is a uint16_t handed straight to POOL_IOC_LISTEN, and
 * atoi() bounds nothing: "99999" wrapped to 34463 and "abc" became 0.
 *
 * Here that was already half honest — the daemon prints the value it ended up
 * listening on, so a reader of the log could see the wrap — but the ACCEPTANCE
 * was not: poold would start, serve on a port nobody named, and exit 0. It is
 * an error rather than a clamp because the wrap is invisible in the other
 * direction: nothing tells the operator that 99999 was the number they typed.
 *
 * An empty argument is rejected too. strtoul("") consumes nothing, so endptr
 * points at the start of the string and *end alone cannot distinguish it from
 * a value; requiring a digit first also keeps `poold ""` an error instead of a
 * silent listener on POOL_LISTEN_PORT.
 *
 * Returns 0 and stores the port, or -1 with the complaint already printed.
 */
static int parse_port(const char *s, uint16_t *out)
{
    char *end;
    unsigned long v;

    if (!*s) {
        fprintf(stderr, "poold: empty port argument; expected 0..65535\n");
        return -1;
    }
    errno = 0;
    v = strtoul(s, &end, 10);
    if (end == s) {
        fprintf(stderr, "poold: port must be 0..65535, not \"%s\"\n", s);
        return -1;
    }
    if (*end != '\0') {
        fprintf(stderr, "poold: port \"%s\" has trailing junk\n", s);
        return -1;
    }
    if (errno == ERANGE || v > 65535UL) {
        fprintf(stderr, "poold: port must be 0..65535, not \"%s\"\n", s);
        return -1;
    }
    *out = (uint16_t)v;
    return 0;
}

int main(int argc, char **argv)
{
    uint16_t port = POOL_LISTEN_PORT;

    /* T8/RT-U01: refuse to run if tampered with or intercepted */
    if (pool_integrity_selfcheck("poold") < 0)
        return 1;

    if (argc > 1 && parse_port(argv[1], &port) < 0)
        return 1;

    pool_fd = open("/dev/pool", O_RDWR);
    if (pool_fd < 0) {
        perror("open /dev/pool");
        return 1;
    }

    signal(SIGINT, sighandler);
    signal(SIGTERM, sighandler);
    signal(SIGHUP, sighup_handler);

    /* The module refuses to listen until a node identity is loaded
     * (pool-module.service runs 'poolctl identity load'). Fail hard. */
    if (pool_dev_ioctl(pool_fd, POOL_IOC_LISTEN, &port) < 0) {
        perror("POOL_IOC_LISTEN");
        if (errno == ENOKEY)
            fprintf(stderr, "poold: no node identity loaded. Run 'poolctl identity load'\n"
                            "       (create one first with 'poolctl identity new').\n");
        close(pool_fd);
        return 1;
    }
    /* The listener answers on both transports: IP protocol 253 natively,
     * and TCP <port> for peers whose path does not carry protocol 253 yet */
    printf("POOL daemon listening on IP protocol %d and TCP port %d\n",
           POOL_IP_PROTO, port);

    while (running) {
        sleep(1);

        /* X1: `systemctl reload poold` sends SIGHUP and nothing else, so this
         * is where a reload is recognised. `systemctl reload` must not kill
         * the daemon and `ExecReload=/bin/kill -HUP $MAINPID` in
         * poold.service must not be a no-op: with no handler here SIGHUP's
         * default disposition ended the process and Restart=on-failure started
         * a new one, so a reload read as a restart with a new PID. */
        if (sighup_pending) {
            sighup_pending = 0;
            printf("POOL daemon: SIGHUP received; nothing to re-read (poold "
                   "takes no configuration file). Still listening on port %d.\n",
                   port);
            fflush(stdout);
        }
    }

    printf("POOL daemon shutting down\n");
    /* its own listener: STOP would stop every service on the node */
    pool_dev_ioctl(pool_fd, POOL_IOC_UNLISTEN, &port);
    close(pool_fd);
    return 0;
}
