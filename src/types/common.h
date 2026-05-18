// SPDX-License-Identifier: MIT
#ifndef TYPES_COMMON_H
#define TYPES_COMMON_H

#include <stdint.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <pthread.h>
#include <time.h>
#include <stdbool.h>

/* PCEP共通ヘッダー (RFC 5440 Section 6.1) 
   0                   1                   2                   3
   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  | Ver |  Flags  |  Message-Type |       Message-Length          |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
*/
struct pcep_common_header {
    uint8_t ver_flags;      /* Version (3 bits) + Flags (5 bits) */
    uint8_t message_type;   /* Message-Type (8 bits) */
    uint16_t message_length; /* Message-Length (16 bits) in network byte order */
} __attribute__((packed));

#define PCEP_VERSION 1

/* PCEP メッセージタイプ */
enum pcep_message_type {
    PCEP_MSG_OPEN = 1,
    PCEP_MSG_KEEPALIVE = 2,
    PCEP_MSG_PCREQ = 3,
    PCEP_MSG_PCREP = 4,
    PCEP_MSG_PCNTF = 5,
    PCEP_MSG_PCERR = 6,
    PCEP_MSG_CLOSE = 7,
    PCEP_MSG_PCRPT = 10,
    PCEP_MSG_PCUPD = 11,
    PCEP_MSG_PCINITIATE = 12,
    /* マルチキャスト拡張 */
    PCEP_MSG_MCAST_JOIN = 20,
    PCEP_MSG_MCAST_LEAVE = 21,
    PCEP_MSG_MCAST_UPDATE = 22,
    PCEP_MSG_MCAST_REPORT = 23,
};

// PCEPオブジェクトヘッダー (RFC 5440 Section 7.2)

struct pcep_object_header {
    uint8_t object_class;
    uint8_t ot_flags;  /* OT(4bits) + Reserved(2bits) + P(1bit) + I(1bit) */
    uint16_t length;
} __attribute__((packed));

/* PCEPオブジェクトクラス */
enum pcep_object_class {
    PCEP_OBJ_OPEN = 1,
    PCEP_OBJ_RP = 2,
    PCEP_OBJ_NOPATH = 3,
    PCEP_OBJ_ENDPOINTS = 4,
    PCEP_OBJ_BANDWIDTH = 5,
    PCEP_OBJ_METRIC = 6,
    PCEP_OBJ_ERO = 7,
    PCEP_OBJ_RRO = 8,
    PCEP_OBJ_LSPA = 9,
    PCEP_OBJ_IRO = 10,
    PCEP_OBJ_SVEC = 11,
    PCEP_OBJ_LSP = 32,
    PCEP_OBJ_SRP = 33,
    /* マルチキャスト拡張 (Pola PCEと一致させる) */
    PCEP_OBJ_MGROUP = 0x30,    /* 48 */
    PCEP_OBJ_MCLIENT = 0x31,   /* 49 */
    PCEP_OBJ_REPTREE = 0x32,   /* 50 - 未使用 */
    PCEP_OBJ_SRV6_RPATH = 0x32, /* 50 - SRv6RPATHObject */
};

/* マルチキャストグループオブジェクト */
struct pcep_mgroup_object {
    struct pcep_object_header hdr;
    uint16_t group_id;
    uint16_t session_id;
    struct in6_addr group_addr;
    uint8_t flags;
    uint8_t reserved[3];
} __attribute__((packed));

/* マルチキャストクライアントオブジェクト */
struct pcep_mclient_object {
    struct pcep_object_header hdr;
    struct in6_addr client_addr;
    uint8_t priority;
    uint8_t qos_class;
    uint16_t bandwidth_kbps;
    uint32_t latency_ms;
    uint8_t reliability;
    uint8_t reserved[3];
} __attribute__((packed));

/* SRv6レプリケーションパスオブジェクト */
struct pcep_srv6_rpath_object {
    struct pcep_object_header hdr;
    struct in6_addr dest_addr;
    uint8_t sid_count;
    uint8_t action;
    uint16_t flags;
    /* SIDリストが続く */
} __attribute__((packed));

#define RPATH_ACTION_ADD    1
#define RPATH_ACTION_DELETE 2
#define RPATH_ACTION_MODIFY 3

/* MCASTJoin/Leaveメッセージ（UDP経由で受信） */
struct mcast_join_message {
    uint8_t msg_type;              /* 1: JOIN, 2: LEAVE */
    uint8_t reserved;
    uint16_t group_id;
    struct in6_addr client_addr;
} __attribute__((packed));

#define MCAST_MSG_JOIN  1
#define MCAST_MSG_LEAVE 2

/* PCEPセッション状態 */
enum pcep_session_state {
    PCEP_STATE_IDLE,
    PCEP_STATE_TCP_PENDING,
    PCEP_STATE_OPEN_WAIT,
    PCEP_STATE_KEEPWAIT,
    PCEP_STATE_SESSION_UP,
};

/* PCEPセッション */
struct pcep_session {
    int sockfd;
    int af_family;                      /* AF_INET or AF_INET6 */
    union {
        struct sockaddr_in pce_addr4;   /* IPv4アドレス */
        struct sockaddr_in6 pce_addr6;  /* IPv6アドレス */
    } pce_addr;
    union {
        struct sockaddr_in local_addr4;
        struct sockaddr_in6 local_addr6;
    } local_addr;
    enum pcep_session_state state;
    uint8_t session_id;
    uint8_t keepalive_timer;
    uint8_t dead_timer;
    time_t last_activity;
    int stateful_mode;              /* -1: auto, 0: disabled, 1: enabled */
    bool pce_supports_stateful;     /* PCEがStatefulをサポートしているか */
    pthread_mutex_t send_lock;
};

#endif /* TYPES_COMMON_H */