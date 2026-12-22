/* Read-only SOL_TCP option for sockets handled by pool_takeover.
 * Native int: established wire version, or zero for no active session.
 * Stock TCP sockets return ENOPROTOOPT. */
#ifndef POOL_SOCKOPT_H
#define POOL_SOCKOPT_H
#define TCP_POOL_VERSION 0x504f4f4c
#endif
