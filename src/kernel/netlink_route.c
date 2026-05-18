// SPDX-License-Identifier: MIT
/*
 * netlink_route.c -- SRv6 route management via RTNETLINK
 *
 * Installs/removes SRv6 H.Encaps routes in the kernel routing table.
 * This is what a standard PCEP client (PCC) should do with the path
 * computed by the PCE: apply it to the kernel network routing table.
 *
 * Wire equivalent:
 *   ip -6 route add <dst>/128 encap seg6 mode encap segs <s1,s2,...> dev <oif>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/lwtunnel.h>
#include <linux/seg6_iptunnel.h>
#include <linux/ipv6.h>
#include "netlink_route.h"

/* SEG6 encapsulation mode: H.Encaps (wrap original packet in new IPv6+SRH) */
#ifndef SEG6_IPTUN_MODE_ENCAP
#define SEG6_IPTUN_MODE_ENCAP 1
#endif

/* Maximum Netlink message buffer */
#define NL_BUF_SIZE 4096

/* Helper: append a Netlink attribute */
static int nl_addattr(struct nlmsghdr *n, int maxlen,
                      int type, const void *data, int alen)
{
    int len = RTA_LENGTH(alen);
    struct rtattr *rta;

    if ((int)(NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(len)) > maxlen) {
        fprintf(stderr, "[nl_route] Message too large\n");
        return -1;
    }
    rta = (struct rtattr *)((uint8_t *)n + NLMSG_ALIGN(n->nlmsg_len));
    rta->rta_type = type;
    rta->rta_len  = len;
    if (alen && data)
        memcpy(RTA_DATA(rta), data, alen);
    n->nlmsg_len = NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(len);
    return 0;
}

/* Helper: start a nested attribute, return pointer to its rtattr */
static struct rtattr *nl_nest_start(struct nlmsghdr *n, int maxlen, int type)
{
    struct rtattr *nest = (struct rtattr *)
        ((uint8_t *)n + NLMSG_ALIGN(n->nlmsg_len));
    nl_addattr(n, maxlen, type, NULL, 0);
    return nest;
}

/* Helper: close a nested attribute */
static void nl_nest_end(struct nlmsghdr *n, struct rtattr *nest)
{
    nest->rta_len = (uint8_t *)n + NLMSG_ALIGN(n->nlmsg_len) - (uint8_t *)nest;
}

/*
 * Build and send an RTM_NEWROUTE or RTM_DELROUTE Netlink message.
 * For ADD: include SEG6 encap attributes.
 * For DEL: dst + prefix_len only.
 */
static int netlink_route_op(int op_type,  /* RTM_NEWROUTE or RTM_DELROUTE */
                             const struct in6_addr *dst, int prefix_len,
                             const struct in6_addr *sids, int sid_count,
                             const char *oif_name)
{
    /* Allocate message buffer */
    uint8_t buf[NL_BUF_SIZE];
    memset(buf, 0, sizeof(buf));

    /* --- Netlink + Route message headers --- */
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type  = op_type;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    if (op_type == RTM_NEWROUTE)
        nlh->nlmsg_flags |= NLM_F_CREATE | NLM_F_REPLACE;
    nlh->nlmsg_seq   = 1;
    nlh->nlmsg_len   = NLMSG_LENGTH(sizeof(struct rtmsg));

    struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(nlh);
    rtm->rtm_family   = AF_INET6;
    rtm->rtm_dst_len  = (uint8_t)prefix_len;
    rtm->rtm_table    = RT_TABLE_MAIN;
    rtm->rtm_protocol = RTPROT_STATIC;
    rtm->rtm_type     = RTN_UNICAST;
    rtm->rtm_scope    = RT_SCOPE_UNIVERSE;

    /* RTA_DST */
    if (nl_addattr(nlh, sizeof(buf), RTA_DST, dst, sizeof(*dst)) < 0)
        return -1;

    if (op_type == RTM_NEWROUTE && sids && sid_count > 0) {
        /* RTA_ENCAP_TYPE = LWTUNNEL_ENCAP_SEG6 */
        uint16_t encap_type = LWTUNNEL_ENCAP_SEG6;
        if (nl_addattr(nlh, sizeof(buf), RTA_ENCAP_TYPE,
                       &encap_type, sizeof(encap_type)) < 0)
            return -1;

        /*
         * RTA_ENCAP contains a nested attribute SEG6_IPTUNNEL_SRH
         * whose value is:
         *   struct seg6_iptunnel_encap { int mode; struct ipv6_sr_hdr srh[0]; }
         * followed immediately by the variable-length SRH.
         *
         * SRH layout (RFC 8754):
         *   nexthdr    : 0  (kernel fills)
         *   hdrlen     : (sid_count * 2)  [units of 8 bytes, excl. first 8]
         *   type       : 4  (SRH)
         *   segments_left: sid_count - 1
         *   first_segment: sid_count - 1
         *   flags      : 0
         *   reserved   : 0
         *   segments[0..N-1]: SID list in REVERSE of PCEP order
         *     (segments[0] = last hop, segments[N-1] = first hop)
         */
        int srh_data_len = sizeof(struct ipv6_sr_hdr)
                           + sid_count * sizeof(struct in6_addr);
        int encap_len    = sizeof(int) + srh_data_len; /* mode + srh */

        uint8_t encap_buf[512];
        if (encap_len > (int)sizeof(encap_buf)) {
            fprintf(stderr, "[nl_route] Too many SIDs\n");
            return -1;
        }
        memset(encap_buf, 0, encap_len);

        /* mode = SEG6_IPTUN_MODE_ENCAP */
        int mode = SEG6_IPTUN_MODE_ENCAP;
        memcpy(encap_buf, &mode, sizeof(int));

        struct ipv6_sr_hdr *srh =
            (struct ipv6_sr_hdr *)(encap_buf + sizeof(int));
        srh->nexthdr       = 0;
        srh->hdrlen        = (uint8_t)(sid_count * 2);
        srh->type          = 4;
        srh->segments_left = (uint8_t)(sid_count - 1);
        srh->first_segment = (uint8_t)(sid_count - 1);
        srh->flags         = 0;

        /*
         * Reverse PCEP SID order into SRH segment list:
         *   PCEP: [s0, s1, ..., sN-1]  (s0 = first hop)
         *   SRH:  [sN-1, ..., s1, s0]  (index 0 = last hop)
         */
        for (int i = 0; i < sid_count; i++)
            memcpy(&srh->segments[i],
                   &sids[sid_count - 1 - i],
                   sizeof(struct in6_addr));

        /* Nest: RTA_ENCAP -> SEG6_IPTUNNEL_SRH */
        struct rtattr *nest = nl_nest_start(nlh, sizeof(buf), RTA_ENCAP);
        if (!nest) return -1;
        if (nl_addattr(nlh, sizeof(buf), SEG6_IPTUNNEL_SRH,
                       encap_buf, encap_len) < 0)
            return -1;
        nl_nest_end(nlh, nest);

        /* RTA_OIF (output interface) */
        if (oif_name) {
            int oif = (int)if_nametoindex(oif_name);
            if (oif > 0) {
                if (nl_addattr(nlh, sizeof(buf), RTA_OIF,
                               &oif, sizeof(oif)) < 0)
                    return -1;
            }
        }
    }

    /* Open Netlink socket */
    int nlfd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (nlfd < 0) {
        perror("[nl_route] socket");
        return -1;
    }

    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (bind(nlfd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("[nl_route] bind");
        close(nlfd);
        return -1;
    }

    /* Send */
    if (send(nlfd, nlh, nlh->nlmsg_len, 0) < 0) {
        perror("[nl_route] send");
        close(nlfd);
        return -1;
    }

    /* Receive ACK */
    uint8_t ack_buf[256];
    int     ack_len = recv(nlfd, ack_buf, sizeof(ack_buf), 0);
    close(nlfd);

    if (ack_len < 0) {
        perror("[nl_route] recv ack");
        return -1;
    }

    struct nlmsghdr *ack = (struct nlmsghdr *)ack_buf;
    if (ack->nlmsg_type == NLMSG_ERROR) {
        struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(ack);
        if (err->error != 0) {
            errno = -err->error;
            perror("[nl_route] RTM operation failed");
            return -1;
        }
    }

    return 0;
}

int netlink_add_srv6_route(const struct in6_addr *dst, int prefix_len,
                           const struct in6_addr *sids, int sid_count,
                           const char *oif_name)
{
    char dst_str[64];
    inet_ntop(AF_INET6, dst, dst_str, sizeof(dst_str));
    printf("[nl_route] Adding SRv6 route %s/%d with %d SID(s)\n",
           dst_str, prefix_len, sid_count);

    int ret = netlink_route_op(RTM_NEWROUTE, dst, prefix_len,
                               sids, sid_count, oif_name);
    if (ret == 0)
        printf("[nl_route] Route installed successfully\n");
    return ret;
}

int netlink_del_srv6_route(const struct in6_addr *dst, int prefix_len)
{
    char dst_str[64];
    inet_ntop(AF_INET6, dst, dst_str, sizeof(dst_str));
    printf("[nl_route] Deleting route %s/%d\n", dst_str, prefix_len);
    return netlink_route_op(RTM_DELROUTE, dst, prefix_len, NULL, 0, NULL);
}
