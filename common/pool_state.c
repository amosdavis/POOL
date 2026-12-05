/*
 * pool_state.c - POOL Protocol State Machine (Entity layer, compiled)
 *
 * Clean Architecture: this is the innermost Entity — pure business logic
 * with NO framework dependencies. It compiles in isolation (only needs
 * pool_proto.h) and is unit-testable without the kernel, satisfying the
 * "Testable" and "Independent of Frameworks" guarantees.
 *
 * The kernel module links this via linux/Kbuild. The function signatures
 * are declared in common/pool_state.h.
 */

#include "pool_proto.h"

/* Packet type validity matrix per session state.
 * Returns 1 if the given packet type is valid in the given state. */
int pool_state_valid_pkt(uint8_t state, uint8_t pkt_type)
{
    switch (state) {
    case POOL_STATE_IDLE:
        return pkt_type == POOL_PKT_INIT;
    case POOL_STATE_INIT_SENT:
        return pkt_type == POOL_PKT_CHALLENGE;
    case POOL_STATE_CHALLENGED:
        return pkt_type == POOL_PKT_RESPONSE ||
               pkt_type == POOL_PKT_ACK;
    case POOL_STATE_ESTABLISHED:
        return pkt_type == POOL_PKT_DATA      ||
               pkt_type == POOL_PKT_ACK       ||
               pkt_type == POOL_PKT_HEARTBEAT ||
               pkt_type == POOL_PKT_REKEY     ||
               pkt_type == POOL_PKT_CLOSE     ||
               pkt_type == POOL_PKT_CONFIG    ||
               pkt_type == POOL_PKT_ROLLBACK  ||
               pkt_type == POOL_PKT_DISCOVER  ||
               pkt_type == POOL_PKT_JOURNAL   ||
               pkt_type == POOL_PKT_INTEGRITY;
    case POOL_STATE_REKEYING:
        /* SESS-04: REKEYING is the window between installing new traffic
         * keys and hearing the peer's. Traffic keeps flowing on the new
         * keys, so every packet an established peer may send is valid
         * here; only the state the session reports differs. */
        return pkt_type == POOL_PKT_DATA      ||
               pkt_type == POOL_PKT_ACK       ||
               pkt_type == POOL_PKT_HEARTBEAT ||
               pkt_type == POOL_PKT_REKEY     ||
               pkt_type == POOL_PKT_CLOSE     ||
               pkt_type == POOL_PKT_CONFIG    ||
               pkt_type == POOL_PKT_ROLLBACK  ||
               pkt_type == POOL_PKT_DISCOVER  ||
               pkt_type == POOL_PKT_JOURNAL   ||
               pkt_type == POOL_PKT_INTEGRITY;
    case POOL_STATE_CLOSING:
        return pkt_type == POOL_PKT_CLOSE ||
               pkt_type == POOL_PKT_ACK;
    default:
        return 0;
    }
}

/* Next state after processing a valid packet in the current state. */
uint8_t pool_state_transition(uint8_t state, uint8_t pkt_type)
{
    switch (state) {
    case POOL_STATE_IDLE:
        if (pkt_type == POOL_PKT_INIT)
            return POOL_STATE_INIT_SENT;
        break;
    case POOL_STATE_INIT_SENT:
        if (pkt_type == POOL_PKT_CHALLENGE)
            return POOL_STATE_CHALLENGED;
        break;
    case POOL_STATE_CHALLENGED:
        if (pkt_type == POOL_PKT_RESPONSE || pkt_type == POOL_PKT_ACK)
            return POOL_STATE_ESTABLISHED;
        break;
    case POOL_STATE_ESTABLISHED:
        if (pkt_type == POOL_PKT_REKEY)
            return POOL_STATE_REKEYING;
        if (pkt_type == POOL_PKT_CLOSE)
            return POOL_STATE_CLOSING;
        return POOL_STATE_ESTABLISHED;
    case POOL_STATE_REKEYING:
        if (pkt_type == POOL_PKT_ACK)
            return POOL_STATE_ESTABLISHED;
        if (pkt_type == POOL_PKT_CLOSE)
            return POOL_STATE_CLOSING;
        /* SESS-04: the peer sends under the new keys — the rekey has
         * settled. pool_session_rekey_settled() acts on this. */
        return POOL_STATE_ESTABLISHED;
    case POOL_STATE_CLOSING:
        break;
    }
    return state;
}
