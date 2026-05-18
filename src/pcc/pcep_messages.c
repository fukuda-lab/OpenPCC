// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include "../../include/srv6_pcc.h"
#include "../types/common.h"
#include "../kernel/sysfs_interface.h"

/* MCAST_UPDATEメッセージ処理 */
int process_mcast_update(struct pcep_session *session, uint8_t *buf, int len)
{
    struct pcep_common_header *hdr = (struct pcep_common_header *)buf;
    uint8_t *p = buf + sizeof(struct pcep_common_header);
    int remaining = len - sizeof(struct pcep_common_header);
    
    (void)session;  /* 未使用パラメータの警告抑制 */
    (void)hdr;      /* 未使用変数の警告抑制 */
    
    printf("Processing MCAST_UPDATE message\n");
    
    while (remaining > (int)sizeof(struct pcep_object_header)) {
        struct pcep_object_header *obj_hdr = (struct pcep_object_header *)p;
        uint16_t obj_len = ntohs(obj_hdr->length);
        
        if (obj_len > (uint16_t)remaining)
            break;
        
        switch (obj_hdr->object_class) {
        case PCEP_OBJ_SRV6_RPATH: {
            struct pcep_srv6_rpath_object *rpath = 
                (struct pcep_srv6_rpath_object *)p;
            
            /* SIDリスト取得 */
            struct in6_addr *sids = (struct in6_addr *)(p + sizeof(*rpath));
            int sid_count = rpath->sid_count;
            
            /* パックされた構造体からコピーして警告を回避 */
            struct in6_addr dest_addr;
            memcpy(&dest_addr, &rpath->dest_addr, sizeof(struct in6_addr));
            
            char dest_str[64];
            inet_ntop(AF_INET6, &dest_addr, dest_str, sizeof(dest_str));
            
            printf("  Destination: %s\n", dest_str);
            printf("  SID count: %d\n", sid_count);
            printf("  Action: %s\n", 
                   rpath->action == RPATH_ACTION_ADD ? "ADD" :
                   rpath->action == RPATH_ACTION_DELETE ? "DELETE" : "MODIFY");
            
            /* カーネルモジュールに反映 */
            if (rpath->action == RPATH_ACTION_ADD ||
                rpath->action == RPATH_ACTION_MODIFY) {
                kernel_add_destination(&dest_addr, sids, sid_count);
            } else if (rpath->action == RPATH_ACTION_DELETE) {
                kernel_remove_destination(&dest_addr);
            }
            
            break;
        }
        
        case PCEP_OBJ_MGROUP: {
            struct pcep_mgroup_object *mgroup = (struct pcep_mgroup_object *)p;
            printf("  Group ID: %u\n", ntohs(mgroup->group_id));
            printf("  Session ID: %u\n", ntohs(mgroup->session_id));
            break;
        }
        
        default:
            printf("  Unknown object class: %d\n", obj_hdr->object_class);
            break;
        }
        
        p += obj_len;
        remaining -= obj_len;
    }
    
    return 0;
}
