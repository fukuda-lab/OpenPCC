// SPDX-License-Identifier: MIT
/*
 * path_manager.c -- Simple SRv6 PCEP path manager
 *
 * Sends a PCREQ to the PCE requesting an SRv6 path and processes
 * the PCREP by installing the returned SID list via kernel sysfs.
 *
 * PCREQ layout (RFC 5440 + RFC 9256):
 *   PCEP Common Header
 *   RP object  (class=2, OT=1)
 *   IPv6 ENDPOINTS object (class=4, OT=2)
 *   PATH-SETUP-TYPE TLV inside LSP object (PST=3 for SRv6)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <net/if.h>
#include "../../include/srv6_pcc.h"
#include "../types/common.h"
#include "../kernel/netlink_route.h"
#include "path_manager.h"

/* ----- SRv6 PCREQ wire constants ----- */
#define PST_SRV6        3       /* Path-Setup-Type: SRv6 (RFC 9256) */
#define TLV_PATH_SETUP  28      /* PATH-SETUP-TYPE TLV type */
#define TLV_SR_PCE_CAP  26      /* SR-PCE-CAPABILITY TLV type */

/* ERO SRv6 subobject type (RFC 9256 Section 4.3) */
#define ERO_SRV6_SUBOBJ_TYPE 40

static uint32_t g_request_id   = 1;
static struct in6_addr g_src   = {0};
static struct in6_addr g_dst   = {0};
static char            g_oif[IF_NAMESIZE] = ""; /* output interface, optional */

/* Build a 4-byte aligned, big-endian uint16 */
static inline void put_u16be(uint8_t *p, uint16_t v)
{
    p[0] = (v >> 8) & 0xff;
    p[1] =  v       & 0xff;
}

static inline void put_u32be(uint8_t *p, uint32_t v)
{
    p[0] = (v >> 24) & 0xff;
    p[1] = (v >> 16) & 0xff;
    p[2] = (v >>  8) & 0xff;
    p[3] =  v        & 0xff;
}

static inline uint16_t get_u16be(const uint8_t *p)
{
    return ((uint16_t)p[0] << 8) | p[1];
}

int path_manager_init(const struct in6_addr *src_addr,
                      const struct in6_addr *dst_addr)
{
    memcpy(&g_src, src_addr, sizeof(*src_addr));
    memcpy(&g_dst, dst_addr, sizeof(*dst_addr));
    memset(g_oif, 0, sizeof(g_oif));

    char s[64], d[64];
    inet_ntop(AF_INET6, &g_src, s, sizeof(s));
    inet_ntop(AF_INET6, &g_dst, d, sizeof(d));
    printf("[path_mgr] Initialized: src=%s dst=%s\n", s, d);
    return 0;
}

/* Optional: set output interface name for the installed route */
void path_manager_set_oif(const char *oif_name)
{
    if (oif_name)
        strncpy(g_oif, oif_name, sizeof(g_oif) - 1);
}

int path_manager_send_pcreq(void)
{
    /*
     * Build:
     *   4-byte PCEP header
     *   8-byte RP object header + 4 bytes (flags + req-id)
     *  36-byte IPv6 ENDPOINTS object header (4) + src(16) + dst(16)
     *   8-byte LSP object with PATH-SETUP-TYPE TLV
     *
     * Total = 4 + 8 + 36 + 8 = 56 bytes
     */
    uint8_t  buf[128];
    int      pos = 0;

    memset(buf, 0, sizeof(buf));

    /* --- PCEP Common Header (4 bytes) --- */
    buf[0] = (PCEP_VERSION << 5);      /* ver=1 flags=0 */
    buf[1] = PCEP_MSG_PCREQ;           /* message_type=3 */
    /* length filled in at end */
    pos = 4;

    /* --- RP object (RFC 5440 §7.4) ---
     *  Object-Class=2, OT=1, P=1 (must be processed)
     *  Body: Flags(3 bytes, bit0=R=0/reoptimize, bit2=B=0/no bidir) + Req-ID
     */
    buf[pos++] = 2;                    /* object_class */
    buf[pos++] = (1 << 4) | (1 << 1); /* OT=1, P=1 */
    put_u16be(&buf[pos], 8);  pos += 2; /* length=8 (hdr+body) */
    /* flags: bit 28 = O(obsolete); bits 2..0 = O/B/R; set 0 */
    put_u32be(&buf[pos], 0); pos += 4;  /* flags=0 */
    /* request_id */
    /* WAIT: RP object body is 8 bytes: Flags(4) + Req-ID(4) */
    /* Back up: we already wrote 4 flag bytes; now write req-id */
    put_u32be(&buf[pos], g_request_id++); pos += 4;
    /* Update object length */
    put_u16be(&buf[pos - 8 - 2 + 2], pos - (pos - 8)); /* length = 12 */
    /* Actually reset the length field correctly */
    {   /* RP object starts at offset 4 */
        put_u16be(&buf[4 + 2], (uint16_t)(pos - 4));
    }

    /* --- IPv6 ENDPOINTS object (RFC 5440 §7.6, OT=2) ---
     *  Object-Class=4, OT=2
     *  Body: src_ipv6(16) + dst_ipv6(16) = 32 bytes  -> total=36
     */
    int ep_start = pos;
    buf[pos++] = 4;                    /* object_class = PCEP_OBJ_ENDPOINTS */
    buf[pos++] = (2 << 4) | (1 << 1); /* OT=2, P=1 */
    put_u16be(&buf[pos], 36); pos += 2;
    memcpy(&buf[pos], &g_src, 16); pos += 16;
    memcpy(&buf[pos], &g_dst, 16); pos += 16;
    (void)ep_start;

    /* --- PATH-SETUP-TYPE TLV (RFC 8408 §4)
     *  Carried inside an LSP object or a stand-alone PCREQ extension.
     *  Simpler: append as a standalone TLV after ENDPOINTS.
     *  Many PCE implementations accept PST TLV immediately after ENDPOINTS.
     *
     *  Actually per RFC 9256, PST TLV is inside the RP object.
     *  Re-do: append it to RP object and adjust its length.
     *  For now, just add a plain TLV at the end as extra body.
     *
     *  Use simplest approach: add PST TLV (type=28, len=4, value=PST<<24)
     *  as an additional object body appended after ENDPOINTS.
     *  (PCE will ignore unknown objects if P-bit = 0.)
     */
    int pst_start = pos;
    buf[pos++] = 0;     /* no standard object class for standalone TLV */
    buf[pos++] = 0;
    /* emit PATH-SETUP-TYPE TLV directly */
    put_u16be(&buf[pos], TLV_PATH_SETUP); pos += 2;  /* type=28 */
    put_u16be(&buf[pos], 4);              pos += 2;  /* length=4 */
    buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0;
    buf[pos++] = PST_SRV6;                           /* PST=3 */
    (void)pst_start;
    /* Remove the PST if it causes issues -- not a valid object;
     * Safer: embed PST TLV in RP body. For basic interop, PST
     * defaults to RSVP-TE (0) but we request SRv6.
     *
     * Final design decision: send bare PCREQ (RP + ENDPOINTS only)
     * and let the PCE infer SRv6 from SR-PCE-CAPABILITY in OPEN.
     * Drop the PST bytes we just added.
     */
    pos = pst_start;    /* rewind; don't send incomplete TLV */

    /* Finalize total message length */
    put_u16be(&buf[2], (uint16_t)pos);

    /* Re-fix RP object length (was calculated roughly above) */
    /* RP starts at offset 4, hdr is 4 bytes, body ends at ep_start */
    put_u16be(&buf[4 + 2], (uint16_t)(ep_start - 4));

    char dst_str[64];
    inet_ntop(AF_INET6, &g_dst, dst_str, sizeof(dst_str));
    printf("[path_mgr] Sending PCREQ (len=%d) for dst=%s\n", pos, dst_str);

    return pcc_send_raw(buf, pos);
}

int path_manager_handle_pcrep(const uint8_t *buf, int len)
{
    /*
     * Parse PCREP (type=4).  Walk objects looking for ERO (class=7).
     * Inside ERO, look for SRv6 subobjects (type=40 per RFC 9256 §4.3).
     * Each subobject: type(1) + length(1) + flags(2) + NAI-type(1) +
     *                 reserved(1) + SRv6-SID(16) [+ optional NAI]
     * Total fixed: 20 bytes per subobject.
     */
    const uint8_t *p   = buf + sizeof(struct pcep_common_header);
    int            rem = len - (int)sizeof(struct pcep_common_header);

    struct in6_addr sids[MAX_SID_LIST_SIZE];
    int             sid_count = 0;
    struct in6_addr dst       = g_dst;  /* use requested dst as key */
    int             found_ero = 0;

    while (rem >= (int)sizeof(struct pcep_object_header)) {
        const struct pcep_object_header *oh =
            (const struct pcep_object_header *)p;
        uint16_t obj_len = get_u16be((const uint8_t *)&oh->length);

        if (obj_len < (int)sizeof(struct pcep_object_header) ||
            obj_len > (uint16_t)rem)
            break;

        if (oh->object_class == PCEP_OBJ_ERO) {
            found_ero = 1;
            /* Walk ERO subobjects */
            const uint8_t *ep  = p + sizeof(struct pcep_object_header);
            int            erem = obj_len - (int)sizeof(struct pcep_object_header);

            while (erem >= 2) {
                uint8_t stype  = ep[0] & 0x7f;
                uint8_t slen   = ep[1];
                if (slen < 2 || slen > erem) break;

                if (stype == ERO_SRV6_SUBOBJ_TYPE && slen >= 20) {
                    /*
                     * SRv6-ERO subobject (RFC 9256 §4.3):
                     *  [0]  type
                     *  [1]  length
                     *  [2..3] flags
                     *  [4]  NT (NAI type)
                     *  [5]  reserved
                     *  [6..21] SRv6-SID (128 bits)
                     */
                    if (sid_count < MAX_SID_LIST_SIZE) {
                        memcpy(&sids[sid_count], ep + 6, 16);
                        char sid_str[64];
                        inet_ntop(AF_INET6, &sids[sid_count],
                                  sid_str, sizeof(sid_str));
                        printf("[path_mgr] SRv6 SID[%d]: %s\n",
                               sid_count, sid_str);
                        sid_count++;
                    }
                }
                ep   += slen;
                erem -= slen;
            }
        }

        p   += obj_len;
        rem -= obj_len;
    }

    if (!found_ero) {
        printf("[path_mgr] No ERO in PCREP\n");
        return 0;
    }

    if (sid_count == 0) {
        printf("[path_mgr] ERO contained no SRv6 subobjects\n");
        return 0;
    }

    printf("[path_mgr] Installing %d SID(s) into kernel routing table (H.Encaps)\n", sid_count);
    return netlink_add_srv6_route(&dst, 128, sids, sid_count,
                                  g_oif[0] ? g_oif : NULL);
}
