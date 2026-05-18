// SPDX-License-Identifier: MIT
#ifndef PATH_MANAGER_H
#define PATH_MANAGER_H

#include <stdint.h>
#include <netinet/in.h>

/*
 * Initialize path manager.
 * src_addr: local node address (PCREQ source endpoint)
 * dst_addr: destination address (PCREQ destination endpoint)
 */
int path_manager_init(const struct in6_addr *src_addr,
                      const struct in6_addr *dst_addr);

/*
 * Send a PCREQ to the PCE requesting an SRv6 path.
 * Called once the PCEP session is UP.
 */
int path_manager_send_pcreq(void);

/*
 * Process a PCREP message.
 * Parses ERO SRv6 subobjects and installs them via kernel sysfs.
 * buf/len: raw PCEP message bytes (including common header).
 */
int path_manager_handle_pcrep(const uint8_t *buf, int len);

#endif /* PATH_MANAGER_H */
