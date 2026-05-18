// SPDX-License-Identifier: MIT
#ifndef GROUP_MANAGER_H
#define GROUP_MANAGER_H

#include <stdint.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <time.h>
#include <pthread.h>

/* Callback type for group_manager_foreach_client */
typedef void (*group_client_cb)(uint16_t group_id,
                                const struct in6_addr *client_addr,
                                uint8_t priority, uint8_t qos_class,
                                void *userdata);

/* Initialize group manager */
int group_manager_init(void);

/* Cleanup group manager (frees all memory) */
void group_manager_cleanup(void);

/*
 * Add client to group (auto-creates group if not exists).
 * Returns: 0=added, 1=already exists (idempotent), -1=error
 */
int group_manager_add_client(uint16_t group_id,
                             const struct in6_addr *client_addr,
                             uint8_t priority, uint8_t qos_class);

/*
 * Remove client from group.
 * Returns: 0=removed, 1=not found, -1=error
 */
int group_manager_remove_client(uint16_t group_id,
                                const struct in6_addr *client_addr);

/* Returns true if client exists in group */
bool group_manager_client_exists(uint16_t group_id,
                                 const struct in6_addr *client_addr);

/* Returns client count for group, or -1 if group not found */
int group_manager_get_client_count(uint16_t group_id);

/* Print all group state to stdout */
void group_manager_print_status(void);

/*
 * Iterate over all (group_id, client_addr) pairs.
 * Calls cb for each entry. Safe to call pcc_send_* from cb.
 */
void group_manager_foreach_client(group_client_cb cb, void *userdata);

#endif /* GROUP_MANAGER_H */
