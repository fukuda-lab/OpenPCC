// SPDX-License-Identifier: MIT
#ifndef SRV6_CAPABILITY_H
#define SRV6_CAPABILITY_H

#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>

/* SRv6 Capability TLV Type (experimental) */
#define PCEP_TLV_SRV6_CAPABILITY 65535

/* SRv6 Node Roles */
#define SRV6_ROLE_UNKNOWN  0
#define SRV6_ROLE_HEAD     1
#define SRV6_ROLE_MID      2  /* legacy: same behavior as HEAD for replication */
#define SRV6_ROLE_LEAF     3
#define SRV6_ROLE_BUD      4  /* replicates downstream + local delivery */
#define SRV6_ROLE_TRANSIT  5  /* decrements SL, updates DA, forwards */

/* SRv6 Capability Flags */
#define SRV6_CAP_END_REPLICATE 0x01
#define SRV6_CAP_END_X         0x02
#define SRV6_CAP_END_DX6       0x04

/* SRv6 local information structure */
struct srv6_local_info {
    struct in6_addr host_sid;
    struct in6_addr locator;
    uint8_t locator_len;      /* Locator prefix length (typically 64) */
    char role[16];            /* HEAD, MID, LEAF */
    uint8_t role_value;       /* Numeric role value */
    bool is_replicator;
    uint8_t capabilities;     /* Capability flags bitmap */
};

/**
 * Read local SRv6 information from kernel module sysfs
 * @param info Pointer to store SRv6 information
 * @return 0 on success, -1 on error
 */
int read_local_srv6_info(struct srv6_local_info *info);

/**
 * Build SRv6 Capability TLV for PCEP OPEN message
 * @param buf Buffer to write TLV
 * @param info SRv6 information
 * @return TLV length in bytes
 */
int build_srv6_capability_tlv(uint8_t *buf, struct srv6_local_info *info);

/**
 * Check if SRv6 kernel module is loaded
 * @return true if loaded, false otherwise
 */
bool is_srv6_module_loaded(void);

#endif /* SRV6_CAPABILITY_H */
