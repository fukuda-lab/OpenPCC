// SPDX-License-Identifier: MIT
#ifndef NETLINK_ROUTE_H
#define NETLINK_ROUTE_H

#include <stdint.h>
#include <netinet/in.h>

/*
 * Add an SRv6 H.Encaps route to the kernel routing table via Netlink.
 *
 * dst:       destination IPv6 prefix
 * prefix_len: prefix length (128 for /128 host route)
 * sids:      SID list in PCEP order (first = first hop, last = final hop)
 * sid_count: number of SIDs
 * oif_name:  output interface name (NULL = let kernel choose)
 *
 * Equivalent to:
 *   ip -6 route add <dst>/<pfx> encap seg6 mode encap segs <s1,s2,...> dev <oif>
 */
int netlink_add_srv6_route(const struct in6_addr *dst, int prefix_len,
                           const struct in6_addr *sids, int sid_count,
                           const char *oif_name);

/*
 * Delete an IPv6 route from the routing table via Netlink.
 * Equivalent to: ip -6 route del <dst>/<pfx>
 */
int netlink_del_srv6_route(const struct in6_addr *dst, int prefix_len);

#endif /* NETLINK_ROUTE_H */
