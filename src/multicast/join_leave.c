// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include "../../include/srv6_pcc.h"
#include "group_manager.h"
#include "join_leave.h"

int handle_join(uint16_t group_id, const struct in6_addr *client_addr,
                uint8_t priority, uint8_t qos_class)
{
    int ret;
    char addr_str[64];
    inet_ntop(AF_INET6, client_addr, addr_str, sizeof(addr_str));

    ret = group_manager_add_client(group_id, client_addr, priority, qos_class);
    if (ret == 1) {
        printf("[join_leave] %s already in group %u, resending JOIN\n",
               addr_str, group_id);
    } else if (ret < 0) {
        fprintf(stderr, "[join_leave] group_manager_add_client failed\n");
        return -1;
    }

    ret = pcc_send_join_request(group_id, (struct in6_addr *)client_addr);
    if (ret < 0)
        fprintf(stderr, "[join_leave] pcc_send_join_request failed\n");
    return ret;
}

int handle_leave(uint16_t group_id, const struct in6_addr *client_addr)
{
    int ret;
    char addr_str[64];
    inet_ntop(AF_INET6, client_addr, addr_str, sizeof(addr_str));

    ret = group_manager_remove_client(group_id, client_addr);
    if (ret == 1) {
        printf("[join_leave] %s not in group %u, sending LEAVE anyway\n",
               addr_str, group_id);
    }

    ret = pcc_send_leave_request(group_id, (struct in6_addr *)client_addr);
    if (ret < 0)
        fprintf(stderr, "[join_leave] pcc_send_leave_request failed\n");
    return ret;
}

/* Callback for group_manager_foreach_client -- resend JOIN to PCE */
static void resend_join_cb(uint16_t group_id, const struct in6_addr *client_addr,
                           uint8_t priority, uint8_t qos_class, void *userdata)
{
    (void)priority;
    (void)qos_class;
    (void)userdata;
    char addr_str[64];
    inet_ntop(AF_INET6, client_addr, addr_str, sizeof(addr_str));
    printf("[join_leave] Resending JOIN: group=%u client=%s\n",
           group_id, addr_str);
    pcc_send_join_request(group_id, (struct in6_addr *)client_addr);
}

void handle_session_up(void)
{
    printf("[join_leave] Session UP: resending JOIN for all active clients\n");
    group_manager_foreach_client(resend_join_cb, NULL);
}
