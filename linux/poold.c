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
#include <sys/ioctl.h>

#include "pool.h"
#include "../common/pool_integrity.h"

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
    if (ioctl(pool_fd, POOL_IOC_LISTEN, &port) < 0) {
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
    ioctl(pool_fd, POOL_IOC_STOP);
    close(pool_fd);
    return 0;
}
