// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include "srv6_capability.h"

#define SRV6_SYSFS_BASE "/sys/kernel/srv6_rfc9524"

/* Check if SRv6 kernel module is loaded */
bool is_srv6_module_loaded(void) {
    struct stat st;
    return (stat(SRV6_SYSFS_BASE, &st) == 0);
}

/* Trim whitespace from string */
static void trim_whitespace(char *str) {
    char *end;
    
    /* Trim leading space */
    while (*str == ' ' || *str == '\t' || *str == '\n' || *str == '\r') {
        str++;
    }
    
    /* All spaces? */
    if (*str == 0) return;
    
    /* Trim trailing space */
    end = str + strlen(str) - 1;
    while (end > str && (*end == ' ' || *end == '\t' || *end == '\n' || *end == '\r')) {
        end--;
    }
    *(end + 1) = 0;
}

/* Read local SRv6 information from kernel module sysfs */
int read_local_srv6_info(struct srv6_local_info *info) {
    FILE *fp;
    char path[256];
    char buf[256];
    
    if (!info) {
        return -1;
    }
    
    memset(info, 0, sizeof(*info));
    info->capabilities = 0;
    
    /* Check if kernel module is loaded */
    if (!is_srv6_module_loaded()) {
        fprintf(stderr, "SRv6 kernel module not loaded\n");
        return -1;
    }
    
    /* Read Host SID */
    snprintf(path, sizeof(path), "%s/host_sid", SRV6_SYSFS_BASE);
    fp = fopen(path, "r");
    if (fp) {
        if (fgets(buf, sizeof(buf), fp)) {
            trim_whitespace(buf);
            if (inet_pton(AF_INET6, buf, &info->host_sid) == 1) {
                printf("Read host SID: %s\n", buf);
                
                /* Derive locator from host SID (assume /64) */
                memcpy(&info->locator, &info->host_sid, 8);
                memset(((uint8_t*)&info->locator) + 8, 0, 8);
                info->locator_len = 64;
            }
        }
        fclose(fp);
    } else {
        fprintf(stderr, "Warning: Could not read host_sid\n");
    }
    
    /* Read Node Role directly from 'role' sysfs attribute */
    snprintf(path, sizeof(path), "%s/role", SRV6_SYSFS_BASE);
    fp = fopen(path, "r");
    if (fp) {
        if (fgets(buf, sizeof(buf), fp)) {
            trim_whitespace(buf);
            strncpy(info->role, buf, sizeof(info->role) - 1);
            info->role[sizeof(info->role) - 1] = '\0';

            if (strcmp(info->role, "HEAD") == 0) {
                info->role_value = SRV6_ROLE_HEAD;
                info->is_replicator = true;
                info->capabilities |= SRV6_CAP_END_REPLICATE;
            } else if (strcmp(info->role, "BUD") == 0) {
                info->role_value = SRV6_ROLE_BUD;
                info->is_replicator = true;
                info->capabilities |= SRV6_CAP_END_REPLICATE;
            } else if (strcmp(info->role, "TRANSIT") == 0) {
                info->role_value = SRV6_ROLE_TRANSIT;
                info->is_replicator = true;
            } else if (strcmp(info->role, "LEAF") == 0) {
                info->role_value = SRV6_ROLE_LEAF;
                info->is_replicator = false;
            } else {
                info->role_value = SRV6_ROLE_UNKNOWN;
            }

            printf("Read node role: %s (value=%d)\n", info->role, info->role_value);
        }
        fclose(fp);
    } else {
        fprintf(stderr, "Warning: Could not read role attribute\n");
    }
    
    /* All nodes support End.X (Adjacency SID) */
    info->capabilities |= SRV6_CAP_END_X;
    
    /* Check if we have valid information */
    if (info->role_value == SRV6_ROLE_UNKNOWN && 
        IN6_IS_ADDR_UNSPECIFIED(&info->host_sid)) {
        fprintf(stderr, "Warning: No valid SRv6 information found\n");
        return -1;
    }
    
    printf("SRv6 Local Info Summary:\n");
    printf("  Host SID: %s\n", 
           info->host_sid.s6_addr[0] == 0 ? "not set" : "configured");
    printf("  Role: %s (%d)\n", info->role, info->role_value);
    printf("  Is Replicator: %s\n", info->is_replicator ? "yes" : "no");
    printf("  Capabilities: 0x%02x\n", info->capabilities);
    
    return 0;
}

/* Build SRv6 Capability TLV for PCEP OPEN message */
int build_srv6_capability_tlv(uint8_t *buf, struct srv6_local_info *info) {
    uint8_t *p = buf;
    uint16_t tlv_len;
    
    if (!buf || !info) {
        return -1;
    }
    
    /* TLV Type (2 bytes) */
    *(uint16_t*)p = htons(PCEP_TLV_SRV6_CAPABILITY);
    p += 2;
    
    /* TLV Length (2 bytes) - will be filled later */
    uint8_t *len_ptr = p;
    p += 2;
    
    /* Host SID (16 bytes) */
    memcpy(p, &info->host_sid, 16);
    p += 16;
    
    /* Locator (16 bytes) */
    memcpy(p, &info->locator, 16);
    p += 16;
    
    /* Locator Length (1 byte) */
    *p++ = info->locator_len;
    
    /* Node Role (1 byte) */
    *p++ = info->role_value;
    
    /* Capability Flags (1 byte) */
    *p++ = info->capabilities;
    
    /* Reserved (1 byte) */
    *p++ = 0;
    
    /* Calculate and fill TLV length */
    tlv_len = (p - buf) - 4; /* Total length minus TLV header */
    *(uint16_t*)len_ptr = htons(tlv_len);
    
    printf("Built SRv6 Capability TLV: %d bytes (payload: %d bytes)\n", 
           (int)(p - buf), tlv_len);
    
    return (p - buf); /* Total TLV size including header */
}
