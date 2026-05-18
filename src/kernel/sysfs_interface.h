// SPDX-License-Identifier: MIT
#ifndef SYSFS_INTERFACE_H
#define SYSFS_INTERFACE_H

#include <netinet/in.h>

int kernel_add_destination(struct in6_addr *dest, struct in6_addr *sids, int sid_count);
int kernel_remove_destination(struct in6_addr *dest);
int kernel_set_rep_param(struct in6_addr *dest, uint16_t group_id, uint8_t flags);
int kernel_set_host_sid(struct in6_addr *sid);

#endif