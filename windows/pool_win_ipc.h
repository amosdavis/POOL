#ifndef POOL_WIN_IPC_H
#define POOL_WIN_IPC_H

#include <stdint.h>

/* room for a pool_win_data_hdr plus the largest message (POOL_MAX_PAYLOAD),
 * so a pipe SEND never has to cut a message short */
#define POOL_PIPE_MAX_DATA  (65536 + 64)

#ifndef _KERNEL_MODE
#define POOL_SERVICE_NAME   L"POOLProtocol"
#define POOL_DISPLAY_NAME   L"POOL Protected Overlay Transport"
#ifdef POOL_SVC_TEST_PIPE
/* test builds only (make test-service): a separate pipe, see
 * pool_win_service.c; shipped binaries never define this */
#define POOL_PIPE_NAME      L"\\\\.\\pipe\\pool_control_test"
#define POOL_PIPE_NAME_A    "\\\\.\\pipe\\pool_control_test"
#else
#define POOL_PIPE_NAME      L"\\\\.\\pipe\\pool_control"
#define POOL_PIPE_NAME_A    "\\\\.\\pipe\\pool_control"
#endif
#endif

/* Pipe command codes (mirror Linux ioctl commands) */
#define POOL_CMD_LISTEN       1
#define POOL_CMD_CONNECT      2
#define POOL_CMD_SEND         3
#define POOL_CMD_RECV         4
#define POOL_CMD_SESSIONS     5
#define POOL_CMD_CLOSE        6
#define POOL_CMD_STOP         7
#define POOL_CMD_HSKEY        9
#define POOL_CMD_SET_IDENTITY 10
#define POOL_CMD_CHANNEL      11
/* v5 ioctl semantics (linux/pool.h, linux/pool_main.c). The numbers are
 * the pipe's own: 11 was taken by CHANNEL before LISTEN_EX existed. */
#define POOL_CMD_LISTEN_EX    12   /* struct pool_win_listen_req */
#define POOL_CMD_PEERS        13   /* struct pool_win_peers_req */
#define POOL_CMD_ACCEPT       14   /* struct pool_win_accept_req; result: index */
#define POOL_CMD_UNLISTEN     15   /* uint16_t port (0: POOL_LISTEN_PORT) */
/*
 * The first command on a descriptor's anchor connection (pool_dev_open in
 * common/pool_win_compat.h). The reply carries the descriptor's owner token
 * (uint64_t); the service keeps the connection open and, when the client
 * closes it (pool_dev_close, or the process exiting), closes what that
 * descriptor owned: its non-persistent listeners and sessions, as a Linux
 * /dev/pool file's release does. Every other command names its descriptor
 * by that token in pool_pipe_cmd.owner.
 */
#define POOL_CMD_OPEN         16

/* Linux ABI constants the Windows engine and service use (linux/pool.h is
 * the ABI; common/pool_win_compat.h checks these agree with it) */
#ifndef POOL_CONNECT_ANY_PEER
#define POOL_CONNECT_ANY_PEER   0x01
#define POOL_CONNECT_TCP        0x02
#define POOL_CONNECT_RAW        0x04
#define POOL_CONNECT_PERSIST    0x08
#define POOL_CONNECT_FLAGS_ALL  0x0F
#endif
#ifndef POOL_LISTEN_EPHEMERAL
#define POOL_LISTEN_EPHEMERAL   0x01
#define POOL_LISTEN_ALLOWLIST   0x02
#define POOL_LISTEN_PERSIST     0x04
#define POOL_LISTEN_FLAGS_ALL   0x07
#endif
#ifndef POOL_ACCEPT_PERSIST
#define POOL_ACCEPT_PERSIST     0x01
#define POOL_ACCEPT_INTO        0x02
#define POOL_ACCEPT_FLAGS_ALL   0x03
#endif
/* Windows transport only, never in linux/pool.h: the caller's descriptor is
 * nonblocking (O_NONBLOCK on Linux), so ACCEPT takes a session that is
 * there or fails with POOL_WIN_ERR_AGAIN at once */
#define POOL_WIN_ACCEPT_NOWAIT  0x80000000u
#ifndef POOL_PEERS_ADD
#define POOL_PEERS_ADD          1
#define POOL_PEERS_REMOVE       2
#define POOL_PEERS_CLEAR        3
#define POOL_PEERS_MAX          256
#endif
#ifndef POOL_MAX_LISTENERS
#define POOL_MAX_LISTENERS      8
#endif
#ifndef POOL_ROLE_INITIATOR
#define POOL_ROLE_INITIATOR     1
#define POOL_ROLE_RESPONDER     2
#endif

/* POOL_CMD_CHANNEL / IOCTL_POOL_CHANNEL operations (POOL_CHAN_* on Linux):
 * only subscribed channels get receive credit (spec 14.3) */
#define POOL_WIN_CHAN_SUBSCRIBE    1
#define POOL_WIN_CHAN_UNSUBSCRIBE  2
#define POOL_WIN_CHAN_LIST         3   /* reply: 32-byte map of 256 channels */

/* pool_win_data_hdr.flags on SEND (POOL_SEND_NONBLOCK on Linux): with no
 * credit (spec 14), fail with POOL_WIN_ERR_AGAIN instead of waiting */
#define POOL_WIN_SEND_NONBLOCK     0x01

/* Wire error codes mapped to host errno by pool_win_compat.h */
#define POOL_WIN_ERR_GENERIC   (-1000)
#define POOL_WIN_ERR_TIMEDOUT  (-1001)
#define POOL_WIN_ERR_CONNRESET (-1002)
#define POOL_WIN_ERR_NOTCONN   (-1003)
#define POOL_WIN_ERR_ENOKEY    (-1004)
#define POOL_WIN_ERR_IO        (-1005)
#define POOL_WIN_ERR_INVAL     (-1006)
/* message larger than the buffer (recv: the message stays queued and the
 * required size is returned) or larger than POOL_MAX_PAYLOAD (send) */
#define POOL_WIN_ERR_MSGSIZE   (-1007)
/* no free session slot (connect on a full table) */
#define POOL_WIN_ERR_NOSPC     (-1008)
/* no credit from the peer yet and the caller asked not to wait (spec 14) */
#define POOL_WIN_ERR_AGAIN     (-1009)
/* session owned by an intercepted flow; userspace ioctls cannot drive it */
#define POOL_WIN_ERR_BUSY      (-1010)
/* v5 ioctl semantics: each maps to the errno Linux returns */
#define POOL_WIN_ERR_DESTADDRREQ    (-1011)  /* CONNECT names no identity */
#define POOL_WIN_ERR_ACCES          (-1012)  /* refused: identity, owner */
#define POOL_WIN_ERR_PROTONOSUPPORT (-1013)  /* a version other than 5 */
#define POOL_WIN_ERR_CONNREFUSED    (-1014)  /* nothing serves that port */
#define POOL_WIN_ERR_PERM           (-1015)
#define POOL_WIN_ERR_NOENT          (-1016)
#define POOL_WIN_ERR_ADDRINUSE      (-1017)  /* another owner's port */
#define POOL_WIN_ERR_BADF           (-1018)  /* not a POOL descriptor */
#define POOL_WIN_ERR_OPNOTSUPP      (-1019)  /* IP protocol 253: not here */

#pragma pack(push, 1)

struct pool_pipe_cmd {
    uint32_t cmd;
    uint32_t len;
    /* the descriptor's token from POOL_CMD_OPEN (0 only on OPEN itself) */
    uint64_t owner;
    uint8_t  data[POOL_PIPE_MAX_DATA];
};

#define POOL_PIPE_CMD_HDR   16   /* cmd, len, owner */

struct pool_pipe_resp {
    int32_t  result;
    uint32_t len;
    uint8_t  data[POOL_PIPE_MAX_DATA];
};

struct pool_win_connect_req {
    uint8_t  peer_addr[16];
    uint16_t peer_port;
    uint8_t  addr_family;
    uint8_t  pool_version;
    uint8_t  flags;          /* POOL_CONNECT_*, as struct pool_connect_req */
    uint8_t  reserved[3];
    uint8_t  expect_addr[32];
};

/* POOL_CMD_LISTEN_EX / IOCTL_POOL_LISTEN_EX: struct pool_listen_req */
struct pool_win_listen_req {
    uint16_t port;
    uint8_t  flags;          /* POOL_LISTEN_* */
    uint8_t  reserved[5];
};

/* POOL_CMD_ACCEPT / IOCTL_POOL_ACCEPT: struct pool_accept_req, with the
 * POOL_ACCEPT_INTO descriptor carried as what names it on this side: the
 * owner token of its anchor (service) or its device handle (driver) */
struct pool_win_accept_req {
    uint16_t port;           /* 0: any listener the caller may take from */
    uint16_t timeout_ms;     /* 0: POOL_ACCEPT_TIMEOUT_MS */
    uint32_t flags;          /* POOL_ACCEPT_* */
    uint64_t into;
};

/* POOL_CMD_PEERS / IOCTL_POOL_PEERS: struct pool_peers_req */
struct pool_win_peers_req {
    uint8_t  op;             /* POOL_PEERS_* */
    uint8_t  reserved[7];
    uint8_t  addr[32];
};

struct pool_win_channel_req {
    uint32_t session_idx;
    uint8_t  channel;
    uint8_t  operation;     /* POOL_WIN_CHAN_* */
    uint16_t reserved;
};

/*
 * IOCTL_POOL_INTERCEPT (pool.sys only; the user-mode service cannot do it):
 * outbound TCP connections to these remote ports carry POOL, made by the
 * driver on the connection itself (WFP stream callouts, pool_km_wfp.c).
 * GET fills the rest; SET takes enabled, port_count and ports, then fills
 * the rest as GET does.
 */
#define POOL_INTERCEPT_GET        0
#define POOL_INTERCEPT_SET        1
#define POOL_INTERCEPT_MAX_PORTS  16

/* enabled modes for IOCTL_POOL_INTERCEPT */
#define POOL_INTERCEPT_OFF        0   /* connections go out as plain TCP */
#define POOL_INTERCEPT_PORTS_ONLY 1   /* intercept configured Ports only (fail closed) */
#define POOL_INTERCEPT_ANY_PORT   2   /* strict Ports + bidirectional any-port POOL preference */

/* wfp_state */
#define POOL_WFP_OFF             0   /* not started */
#define POOL_WFP_WAIT_BFE        1   /* waiting for the filtering engine */
#define POOL_WFP_ACTIVE          2   /* filters in place */
#define POOL_WFP_FAILED          3   /* could not register; see result */

struct pool_win_intercept {
    uint32_t op;            /* POOL_INTERCEPT_GET or POOL_INTERCEPT_SET */
    uint32_t enabled;       /* POOL_INTERCEPT_OFF / _PORTS_ONLY / _ANY_PORT */
    uint32_t port_count;    /* 1..POOL_INTERCEPT_MAX_PORTS */
    uint16_t ports[POOL_INTERCEPT_MAX_PORTS];
    int32_t  result;        /* 0, or a negative POOL_WIN_ERR_* */
    uint32_t wfp_state;     /* POOL_WFP_* */
    uint32_t flows_active;  /* connections carrying POOL now */
    uint64_t flows_total;   /* connections handed to POOL since load */
    uint64_t flows_failed;  /* of those, reset (handshake or later) */
};

struct pool_win_data_hdr {
    uint32_t session_idx;
    uint8_t  channel;
    uint8_t  flags;
    /* Idle deadline in milliseconds for RECV; 0 = the driver's default.
     * Mirrors pool_recv_req.timeout_ms on Linux, which is the same field
     * under the name `reserved`. */
    uint16_t timeout_ms;
    uint32_t length;
};

struct pool_win_session_info {
    uint32_t index;
    uint8_t  peer_addr[16];
    uint16_t peer_port;
    uint8_t  addr_family;
    uint8_t  state;
    uint8_t  session_id[16];
    uint64_t bytes_sent;
    uint64_t bytes_recv;
    uint64_t packets_sent;
    uint64_t packets_recv;
    uint32_t rekey_count;
    uint64_t rtt_ns;
    uint64_t jitter_ns;
    uint32_t loss_rate_ppm;
    uint32_t throughput_bps;
    uint16_t mtu_current;
    uint16_t queue_depth;
    uint64_t uptime_ns;
    uint32_t tel_rekey_count;
    uint32_t config_version;
    uint32_t state_digest;
    uint64_t journal_head;
    /* v5: who the peer proved to be, and whose the session is (the fields
     * of struct pool_session_info, linux/pool.h) */
    uint8_t  peer_node_addr[32];
    uint64_t peer_kel_sn;
    uint8_t  role;           /* POOL_ROLE_* */
    uint8_t  transport;      /* POOL_TRANSPORT_TCP: the only one here */
    uint16_t service_port;
    uint8_t  owned;          /* the asking descriptor's */
    uint8_t  reserved[3];
};

#pragma pack(pop)

#endif /* POOL_WIN_IPC_H */
