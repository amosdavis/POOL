/*
 * pool_state.h - POOL Protocol State Machine (Platform-Independent)
 *
 * Declares the session state machine transitions and packet validation
 * rules. The implementation lives in common/pool_state.c (a compiled
 * Entity-layer unit, Clean Architecture) so the logic is unit-testable
 * without the kernel.
 *
 * This code uses only pool_proto.h types, making it portable across all
 * target platforms.
 */

#ifndef POOL_STATE_H
#define POOL_STATE_H

#ifndef _POOL_H
#include "pool_proto.h"
#endif

/* Packet type validity matrix per session state.
 * Returns 1 if the given packet type is valid in the given state.
 * Defined in common/pool_state.c. */
int pool_state_valid_pkt(uint8_t state, uint8_t pkt_type);

/* Next state after processing a valid packet in the current state.
 * Returns the unchanged state if the packet is invalid for the state.
 * Defined in common/pool_state.c. */
uint8_t pool_state_transition(uint8_t state, uint8_t pkt_type);

#endif /* POOL_STATE_H */
