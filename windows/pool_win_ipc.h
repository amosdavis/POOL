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

#pragma pack(push, 1)

struct pool_pipe_cmd {
    uint32_t cmd;
    uint32_t len;
    uint8_t  data[POOL_PIPE_MAX_DATA];
};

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
    uint8_t  reserved[4];
    uint8_t  expect_addr[32];
};

struct pool_win_channel_req {
    uint32_t session_idx;
    uint8_t  channel;
    uint8_t  operation;     /* POOL_WIN_CHAN_* */
    uint16_t reserved;
};

struct pool_win_data_hdr {
    uint32_t session_idx;
    uint8_t  channel;
    uint8_t  flags;
    uint16_t reserved;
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
};

#pragma pack(pop)

#endif /* POOL_WIN_IPC_H */
