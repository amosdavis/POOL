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

static void sighandler(int sig)
{
    (void)sig;
    running = 0;
}

int main(int argc, char **argv)
{
    uint16_t port = POOL_LISTEN_PORT;

    /* T8/RT-U01: refuse to run if tampered with or intercepted */
    if (pool_integrity_selfcheck("poold") < 0)
        return 1;

    if (argc > 1)
        port = (uint16_t)atoi(argv[1]);

    pool_fd = open("/dev/pool", O_RDWR);
    if (pool_fd < 0) {
        perror("open /dev/pool");
        return 1;
    }

    signal(SIGINT, sighandler);
    signal(SIGTERM, sighandler);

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
    printf("POOL daemon listening on port %d\n", port);

    while (running) {
        sleep(1);
    }

    printf("POOL daemon shutting down\n");
    pool_dev_ioctl(pool_fd, POOL_IOC_STOP);
    close(pool_fd);
    return 0;
}
