// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <arpa/inet.h>
#include "../../include/srv6_pcc.h"
#include "sysfs_interface.h"

#define SYSFS_BASE "/sys/kernel/srv6_rfc9524"

/* 宛先追加 */
int kernel_add_destination(struct in6_addr *dest, struct in6_addr *sids, int sid_count)
{
    char path[256];
    char cmd[2048];
    char dest_str[64];
    char sid_str[64];
    FILE *fp;
    int i;
    
    snprintf(path, sizeof(path), "%s/add_destination", SYSFS_BASE);
    
    fp = fopen(path, "w");
    if (!fp) {
        perror("fopen add_destination");
        return -1;
    }
    
    /* "destSID sid1,sid2,..." 形式 */
    inet_ntop(AF_INET6, dest, dest_str, sizeof(dest_str));
    snprintf(cmd, sizeof(cmd), "%s", dest_str);
    
    for (i = 0; i < sid_count && i < MAX_SID_LIST_SIZE; i++) {
        inet_ntop(AF_INET6, &sids[i], sid_str, sizeof(sid_str));
        strncat(cmd, " ", sizeof(cmd) - strlen(cmd) - 1);
        strncat(cmd, sid_str, sizeof(cmd) - strlen(cmd) - 1);
        if (i < sid_count - 1)
            strncat(cmd, ",", sizeof(cmd) - strlen(cmd) - 1);
    }
    
    fprintf(fp, "%s\n", cmd);
    fclose(fp);
    
    printf("Kernel: added destination %s with %d SIDs\n", dest_str, sid_count);
    
    return 0;
}

/* 宛先削除 */
int kernel_remove_destination(struct in6_addr *dest)
{
    char path[256];
    char dest_str[64];
    FILE *fp;
    
    snprintf(path, sizeof(path), "%s/remove_destination", SYSFS_BASE);
    
    fp = fopen(path, "w");
    if (!fp) {
        perror("fopen remove_destination");
        return -1;
    }
    
    inet_ntop(AF_INET6, dest, dest_str, sizeof(dest_str));
    fprintf(fp, "%s\n", dest_str);
    fclose(fp);
    
    printf("Kernel: removed destination %s\n", dest_str);
    
    return 0;
}

/* レプリケーションパラメータ設定 */
int kernel_set_rep_param(struct in6_addr *dest, uint16_t group_id, uint8_t flags)
{
    char path[256];
    char dest_str[64];
    FILE *fp;
    
    snprintf(path, sizeof(path), "%s/set_rep_param", SYSFS_BASE);
    
    fp = fopen(path, "w");
    if (!fp) {
        perror("fopen set_rep_param");
        return -1;
    }
    
    inet_ntop(AF_INET6, dest, dest_str, sizeof(dest_str));
    fprintf(fp, "%s %u %x\n", dest_str, group_id, flags);
    fclose(fp);
    
    printf("Kernel: set rep param for %s (group=%u, flags=0x%x)\n",
           dest_str, group_id, flags);
    
    return 0;
}

/* Host SID設定 */
int kernel_set_host_sid(struct in6_addr *sid)
{
    char path[256];
    char sid_str[64];
    FILE *fp;
    
    snprintf(path, sizeof(path), "%s/host_sid", SYSFS_BASE);
    
    fp = fopen(path, "w");
    if (!fp) {
        perror("fopen host_sid");
        return -1;
    }
    
    inet_ntop(AF_INET6, sid, sid_str, sizeof(sid_str));
    fprintf(fp, "%s\n", sid_str);
    fclose(fp);
    
    printf("Kernel: set host SID to %s\n", sid_str);
    
    return 0;
}
