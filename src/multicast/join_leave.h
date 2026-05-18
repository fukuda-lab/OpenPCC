// SPDX-License-Identifier: MIT
#ifndef JOIN_LEAVE_H
#define JOIN_LEAVE_H

#include <stdint.h>
#include <netinet/in.h>

/*
 * Handle a client joining a multicast group.
 * Updates group_manager state and sends MCAST_JOIN to PCE.
 * Returns: 0=success, 1=already joined (JOIN resent anyway), -1=error
 */
int handle_join(uint16_t group_id, const struct in6_addr *client_addr,
                uint8_t priority, uint8_t qos_class);

/*
 * Handle a client leaving a multicast group.
 * Updates group_manager state and sends MCAST_LEAVE to PCE.
 * Returns: 0=success, 1=not found (LEAVE still sent), -1=error
 */
int handle_leave(uint16_t group_id, const struct in6_addr *client_addr);

/*
 * Called when PCEP session becomes UP.
 * Re-sends JOIN for all clients currently tracked in group_manager.
 * Ensures PCE state is synchronized after reconnect.
 */
void handle_session_up(void);

#endif /* JOIN_LEAVE_H */
