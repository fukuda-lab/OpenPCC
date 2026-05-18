// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <fcntl.h>
#include "../../include/srv6_pcc.h"
#include "../types/common.h"
#include "pcep_client.h"
#include "srv6_capability.h"
#include "../multicast/join_leave.h"

static struct pcep_session *g_session = NULL;
static pthread_t recv_thread;
static pthread_t udp_listener_thread;
static pthread_t keepalive_thread;
static int udp_sockfd = -1;
#define MCAST_LISTENER_PORT 5000  /* MCASTメッセージ受信ポート */

/* PCEPヘッダー構築 (RFC 5440 Section 6.1) */
static void build_pcep_header(struct pcep_common_header *hdr, 
                             uint8_t msg_type, uint16_t length)
{
    /* Version (3 bits) + Flags (5 bits) */
    hdr->ver_flags = (PCEP_VERSION << 5);  /* Version = 1, Flags = 0 */
    hdr->message_type = msg_type;
    hdr->message_length = htons(length);  /* Network byte order */
}

/* TCP接続確立 */
static int establish_tcp_connection(struct pcep_session *session)
{
    int sockfd, ret;
    int optval = 1;
    struct sockaddr *pce_sa, *local_sa;
    socklen_t sa_len;
    
    /* アドレスファミリに応じてソケット作成 */
    sockfd = socket(session->af_family, SOCK_STREAM, 0);
    if (sockfd < 0) {
        perror("socket");
        return -1;
    }
    
    /* TCP_NODELAYを有効化 */
    setsockopt(sockfd, IPPROTO_TCP, TCP_NODELAY, &optval, sizeof(optval));
    
    /* アドレスファミリに応じて構造体とサイズを設定 */
    if (session->af_family == AF_INET) {
        local_sa = (struct sockaddr *)&session->local_addr.local_addr4;
        pce_sa = (struct sockaddr *)&session->pce_addr.pce_addr4;
        sa_len = sizeof(struct sockaddr_in);
    } else {
        local_sa = (struct sockaddr *)&session->local_addr.local_addr6;
        pce_sa = (struct sockaddr *)&session->pce_addr.pce_addr6;
        sa_len = sizeof(struct sockaddr_in6);
    }
    
    /* ローカルアドレスをバインド */
    ret = bind(sockfd, local_sa, sa_len);
    if (ret < 0) {
        perror("bind");
        close(sockfd);
        return -1;
    }
    
    /* PCEに接続 */
    ret = connect(sockfd, pce_sa, sa_len);
    if (ret < 0) {
        perror("connect");
        close(sockfd);
        return -1;
    }
    
    printf("TCP connection established to PCE (%s)\n",
           session->af_family == AF_INET ? "IPv4" : "IPv6");
    session->sockfd = sockfd;
    session->state = PCEP_STATE_TCP_PENDING;
    
    return 0;
}

/* PCEP Openメッセージ送信 */
static int send_pcep_open(struct pcep_session *session)
{
    uint8_t buf[256];
    struct pcep_common_header *hdr;
    struct pcep_object_header *obj_hdr;
    uint8_t *p;
    int msg_len, ret;
    
    memset(buf, 0, sizeof(buf));
    p = buf;
    
    /* PCEPヘッダー */
    hdr = (struct pcep_common_header *)p;
    p += sizeof(struct pcep_common_header);
    
    /* OPENオブジェクト */
    obj_hdr = (struct pcep_object_header *)p;
    obj_hdr->object_class = PCEP_OBJ_OPEN;
    obj_hdr->ot_flags = (1 << 4);  /* OT=1, Reserved=0, P=0, I=0 */
    
    uint8_t *obj_start = p;
    p += sizeof(struct pcep_object_header);
    
    /* OPEN body (4 bytes) - RFC 5440 Section 7.3 */
    *p++ = (PCEP_VERSION << 5);  /* Ver(3bits) | Flags(5bits) */
    *p++ = session->keepalive_timer;  /* Keepalive (1 byte) */
    *p++ = session->dead_timer;       /* DeadTimer (1 byte) */
    *p++ = session->session_id;       /* SID (1 byte) */
    
    /* Stateful PCE Capability TLV (RFC 8231) */
    /* stateful_mode: -1=auto (送信), 0=disabled (送信しない), 1=enabled (送信) */
    if (session->stateful_mode != 0) {
        /* TLV Type = 16 (STATEFUL-PCE-CAPABILITY) */
        *p++ = 0x00;  /* Type high byte */
        *p++ = 0x10;  /* Type low byte (16) */
        *p++ = 0x00;  /* Length high byte */
        *p++ = 0x04;  /* Length low byte (4) */
        /* Flags (U=1: Update capability) */
        *p++ = 0x00;
        *p++ = 0x00;
        *p++ = 0x00;
        *p++ = 0x01;  /* U-flag = 1 (LSP Update allowed) */
        
        printf("  Including STATEFUL-PCE-CAPABILITY TLV\n");
    } else {
        printf("  Stateful capability disabled (stateless mode)\n");
    }
    
    /* SRv6 Capability TLV (if kernel module is loaded) */
    if (is_srv6_module_loaded()) {
        struct srv6_local_info srv6_info;
        if (read_local_srv6_info(&srv6_info) == 0) {
            int tlv_len = build_srv6_capability_tlv(p, &srv6_info);
            if (tlv_len > 0) {
                p += tlv_len;
                printf("  Including SRv6-CAPABILITY TLV (%d bytes)\n", tlv_len);
            }
        } else {
            printf("  SRv6 module loaded but could not read info\n");
        }
    } else {
        printf("  SRv6 kernel module not loaded, skipping SRv6 capability\n");
    }
    
    /* OPENオブジェクトの長さを計算して設定 */
    uint16_t obj_len = p - obj_start;
    obj_hdr->length = htons(obj_len);
    
    msg_len = p - buf;
    build_pcep_header(hdr, PCEP_MSG_OPEN, msg_len);
    
    printf("Sending PCEP OPEN: keepalive=%d, dead=%d, session_id=%d, length=%d\n",
           session->keepalive_timer, session->dead_timer, session->session_id, msg_len);
    
    /* デバッグ: 送信データをダンプ */
    printf("OPEN data: ");
    for (int i = 0; i < msg_len; i++) {
        printf("%02x ", buf[i]);
    }
    printf("\n");
    
    ret = send(session->sockfd, buf, msg_len, 0);
    if (ret < 0) {
        perror("send OPEN");
        return -1;
    }
    
    printf("PCEP OPEN sent successfully (%d bytes)\n", ret);
    session->state = PCEP_STATE_OPEN_WAIT;
    
    return 0;
}

/* PCEP Keepaliveメッセージ送信 */
static int send_pcep_keepalive(struct pcep_session *session)
{
    uint8_t buf[32];
    struct pcep_common_header *hdr;
    int msg_len = sizeof(struct pcep_common_header);
    int ret;
    
    hdr = (struct pcep_common_header *)buf;
    build_pcep_header(hdr, PCEP_MSG_KEEPALIVE, msg_len);
    
    pthread_mutex_lock(&session->send_lock);
    ret = send(session->sockfd, buf, msg_len, 0);
    pthread_mutex_unlock(&session->send_lock);
    
    if (ret < 0) {
        perror("send KEEPALIVE");
        return -1;
    }
    
    return 0;
}

/* PCEPメッセージ受信処理 */
static int process_pcep_message(struct pcep_session *session, uint8_t *buf, int len)
{
    struct pcep_common_header *hdr = (struct pcep_common_header *)buf;
    
    if (len < (int)sizeof(struct pcep_common_header)) {
        fprintf(stderr, "Message too short: %d bytes\n", len);
        return -1;
    }
    
    printf("PCEP Message: version=%d, flags=0x%02x, type=%d, length=%d\n",
           hdr->ver_flags >> 5, hdr->ver_flags & 0x1F, hdr->message_type,
           ntohs(hdr->message_length));
    
    switch (hdr->message_type) {
    case PCEP_MSG_OPEN:
        printf("Received PCEP OPEN from PCE\n");
        
        /* PCEのCapabilityを解析 */
        if (len >= (int)(sizeof(struct pcep_common_header) + sizeof(struct pcep_object_header) + 4)) {
            uint8_t *obj_start = buf + sizeof(struct pcep_common_header);
            struct pcep_object_header *obj_hdr = (struct pcep_object_header *)obj_start;
            uint16_t obj_len = ntohs(obj_hdr->length);
            
            /* TLVがあるかチェック (OPEN bodyは4bytes、それ以上あればTLV) */
            if (obj_len > 8) {  /* object header(4) + body(4) = 8 */
                uint8_t *tlv_start = obj_start + 8;
                int tlv_remaining = obj_len - 8;
                
                while (tlv_remaining >= 4) {
                    uint16_t tlv_type = ntohs(*(uint16_t *)tlv_start);
                    uint16_t tlv_len = ntohs(*(uint16_t *)(tlv_start + 2));
                    
                    printf("Found TLV: Type=%d, Length=%d\n", tlv_type, tlv_len);
                    
                    if (tlv_type == 16) {  /* STATEFUL-PCE-CAPABILITY */
                        session->pce_supports_stateful = 1;
                        printf("PCE supports STATEFUL-PCE-CAPABILITY\n");
                        
                        if (tlv_len >= 4 && tlv_remaining >= (int)(4 + tlv_len)) {
                            uint32_t flags = ntohl(*(uint32_t *)(tlv_start + 4));
                            printf("  Flags: 0x%08x (U=%d, S=%d)\n", flags,
                                   (flags >> 31) & 1, (flags >> 30) & 1);
                        }
                    }
                    
                    /* 次のTLVへ (TLV lengthは4-byteアライメント) */
                    int tlv_total = 4 + tlv_len;
                    if (tlv_total % 4) tlv_total += 4 - (tlv_total % 4);
                    tlv_start += tlv_total;
                    tlv_remaining -= tlv_total;
                }
            }
        }
        
        /* Keepalive送信 */
        send_pcep_keepalive(session);
        session->state = PCEP_STATE_KEEPWAIT;
        break;
        
    case PCEP_MSG_KEEPALIVE:
        printf("Received PCEP KEEPALIVE\n");
        session->last_activity = time(NULL);
        if (session->state == PCEP_STATE_KEEPWAIT) {
            session->state = PCEP_STATE_SESSION_UP;
            printf("PCEP session UP\n");
            handle_session_up();
        }
        break;
        
    case PCEP_MSG_MCAST_UPDATE:
        printf("Received MCAST_UPDATE\n");
        /* パス更新処理 */
        process_mcast_update(session, buf, len);
        break;
        
    case PCEP_MSG_PCREP:
        printf("Received PCEP Reply\n");
        break;
        
    case PCEP_MSG_PCERR:
        printf("Received PCEP ERROR\n");
        /* エラーの詳細を表示 */
        if (len >= (int)(sizeof(struct pcep_common_header) + sizeof(struct pcep_object_header))) {
            printf("ERROR: Check PCE logs for details\n");
        }
        return -1;
        
    case PCEP_MSG_CLOSE:
        printf("Received PCEP CLOSE from PCE\n");
        /* CLOSEの理由を確認 */
        if (len > (int)sizeof(struct pcep_common_header)) {
            printf("PCE requested connection close\n");
        }
        return -1;
        
    default:
        printf("Unknown PCEP message type: %d\n", hdr->message_type);
        break;
    }
    
    return 0;
}

/* Keepaliveスレッド */
static void *keepalive_thread_func(void *arg)
{
    struct pcep_session *session = (struct pcep_session *)arg;
    int elapsed = 0;
    int keepalive_interval;
    int dead_interval;

    keepalive_interval = session->keepalive_timer > 0 ? session->keepalive_timer : 30;
    dead_interval      = session->dead_timer      > 0 ? session->dead_timer      : 120;

    printf("Keepalive thread started (ka=%ds dead=%ds)\n",
           keepalive_interval, dead_interval);

    while (!g_shutdown) {
        sleep(1);
        elapsed++;

        if (session->state != PCEP_STATE_SESSION_UP)
            continue;

        /* Send keepalive on interval */
        if (elapsed >= keepalive_interval) {
            elapsed = 0;
            uint8_t kbuf[4];
            struct pcep_common_header *khdr = (struct pcep_common_header *)kbuf;
            khdr->ver_flags     = (PCEP_VERSION << 5);
            khdr->message_type  = PCEP_MSG_KEEPALIVE;
            uint16_t klen = htons(sizeof(kbuf));
            memcpy(&khdr->message_length, &klen, 2);
            pthread_mutex_lock(&session->send_lock);
            send(session->sockfd, kbuf, sizeof(kbuf), 0);
            pthread_mutex_unlock(&session->send_lock);
        }

        /* Check dead timer */
        if ((int)(time(NULL) - session->last_activity) >= dead_interval) {
            fprintf(stderr, "[keepalive] Dead timer expired, disconnecting\n");
            g_shutdown = 1;
            break;
        }
    }

    printf("Keepalive thread stopped\n");
    return NULL;
}

/* 受信スレッド */
static void *recv_thread_func(void *arg)
{
    struct pcep_session *session = (struct pcep_session *)arg;
    /* TCP reassembly buffer */
    uint8_t rbuf[65536];
    int     rbuf_len = 0;
    fd_set  readfds;
    struct  timeval tv;
    int     ret;

    printf("Receive thread started\n");

    while (!g_shutdown) {
        FD_ZERO(&readfds);
        FD_SET(session->sockfd, &readfds);
        tv.tv_sec  = 1;
        tv.tv_usec = 0;

        ret = select(session->sockfd + 1, &readfds, NULL, NULL, &tv);
        if (ret < 0) {
            if (errno == EINTR) continue;
            perror("select");
            goto out;
        }
        if (ret == 0) continue; /* timeout: check g_shutdown */

        /* Read available bytes into reassembly buffer */
        int space = (int)sizeof(rbuf) - rbuf_len;
        if (space <= 0) {
            fprintf(stderr, "[recv] Reassembly buffer full, resetting\n");
            rbuf_len = 0;
            continue;
        }
        ret = recv(session->sockfd, rbuf + rbuf_len, space, 0);
        if (ret <= 0) {
            if (ret < 0) perror("recv");
            else         printf("Connection closed by peer\n");
            goto out;
        }
        session->last_activity = time(NULL);
        rbuf_len += ret;

        /* Extract complete PCEP messages from buffer */
        while (rbuf_len >= (int)sizeof(struct pcep_common_header)) {
            struct pcep_common_header *hdr =
                (struct pcep_common_header *)rbuf;
            uint16_t msg_len;
            memcpy(&msg_len, &hdr->message_length, 2);
            msg_len = ntohs(msg_len);

            if (msg_len < (int)sizeof(struct pcep_common_header)) {
                fprintf(stderr, "[recv] Bogus msg_len=%u, resetting\n", msg_len);
                rbuf_len = 0;
                break;
            }
            if (rbuf_len < (int)msg_len) break; /* wait for rest */

            printf("Received %u-byte PCEP message (type=%u)\n",
                   msg_len, hdr->message_type);
            process_pcep_message(session, rbuf, msg_len);

            /* Shift remainder */
            int rem = rbuf_len - (int)msg_len;
            if (rem > 0)
                memmove(rbuf, rbuf + msg_len, rem);
            rbuf_len = rem;
        }
    }
out:
    printf("Receive thread stopped\n");
    return NULL;
}

/* UDPリスナースレッド - MCASTJoin/Leaveメッセージを受信 */
static void *udp_listener_thread_func(void *arg)
{
    uint8_t buf[256];
    struct sockaddr_in6 client_addr;
    socklen_t addr_len;
    int ret;
    fd_set readfds;
    struct timeval tv;
    
    (void)arg;  /* 未使用パラメータの警告抑制 */
    
    printf("UDP listener thread started (port %d)\n", MCAST_LISTENER_PORT);
    
    while (!g_shutdown) {
        /* Use select with timeout to allow checking g_shutdown periodically */
        FD_ZERO(&readfds);
        FD_SET(udp_sockfd, &readfds);
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        
        ret = select(udp_sockfd + 1, &readfds, NULL, NULL, &tv);
        if (ret < 0) {
            if (errno == EINTR) {
                /* Interrupted by signal, check g_shutdown and continue */
                continue;
            }
            perror("select");
            break;
        }
        
        if (ret == 0) {
            /* Timeout, check g_shutdown and continue */
            continue;
        }
        
        /* Data available, read it */
        addr_len = sizeof(client_addr);
        ret = recvfrom(udp_sockfd, buf, sizeof(buf), 0,
                      (struct sockaddr *)&client_addr, &addr_len);
        
        if (ret < 0) {
            if (!g_shutdown) {
                perror("recvfrom");
            }
            break;
        }
        
        if (ret < (int)sizeof(struct mcast_join_message)) {
            fprintf(stderr, "Received short MCAST message: %d bytes\n", ret);
            continue;
        }
        
        struct mcast_join_message *msg = (struct mcast_join_message *)buf;
        
        /* パックされた構造体からコピーして警告を回避 */
        struct in6_addr client_ip;
        uint16_t group_id;
        memcpy(&client_ip, &msg->client_addr, sizeof(struct in6_addr));
        memcpy(&group_id, &msg->group_id, sizeof(uint16_t));
        
        char client_str[64];
        inet_ntop(AF_INET6, &client_ip, client_str, sizeof(client_str));
        
        printf("Received MCAST message: type=%d, group_id=%u, client=%s\n",
               msg->msg_type, ntohs(group_id), client_str);
        
        /* メッセージタイプに応じてPCEに転送 */
        if (msg->msg_type == MCAST_MSG_JOIN) {
            printf("Processing MCAST_JOIN -> handle_join\n");
            handle_join(ntohs(group_id), &client_ip, 5, 1);
        } else if (msg->msg_type == MCAST_MSG_LEAVE) {
            printf("Processing MCAST_LEAVE -> handle_leave\n");
            handle_leave(ntohs(group_id), &client_ip);
        } else {
            fprintf(stderr, "Unknown MCAST message type: %d\n", msg->msg_type);
        }
    }
    
    printf("UDP listener thread stopped\n");
    return NULL;
}

/* PCC初期化 */
int pcc_init(struct pcc_config *config)
{
    struct pcep_session *session;
    
    session = (struct pcep_session *)calloc(1, sizeof(struct pcep_session));
    if (!session) {
        perror("calloc");
        return -1;
    }
    
    /* アドレスファミリを設定 */
    session->af_family = config->af_family;
    
    /* PCEアドレス設定 */
    if (config->af_family == AF_INET) {
        /* IPv4 */
        session->pce_addr.pce_addr4.sin_family = AF_INET;
        session->pce_addr.pce_addr4.sin_port = htons(config->pce_port);
        if (inet_pton(AF_INET, config->pce_addr_str, 
                     &session->pce_addr.pce_addr4.sin_addr) != 1) {
            fprintf(stderr, "Invalid PCE IPv4 address\n");
            free(session);
            return -1;
        }
    } else {
        /* IPv6 */
        session->pce_addr.pce_addr6.sin6_family = AF_INET6;
        session->pce_addr.pce_addr6.sin6_port = htons(config->pce_port);
        if (inet_pton(AF_INET6, config->pce_addr_str,
                     &session->pce_addr.pce_addr6.sin6_addr) != 1) {
            fprintf(stderr, "Invalid PCE IPv6 address\n");
            free(session);
            return -1;
        }
    }
    
    /* ローカルアドレス設定 */
    if (config->af_family == AF_INET) {
        /* IPv4 */
        session->local_addr.local_addr4.sin_family = AF_INET;
        session->local_addr.local_addr4.sin_port = 0; /* 自動割り当て */
        if (inet_pton(AF_INET, config->local_addr_str,
                     &session->local_addr.local_addr4.sin_addr) != 1) {
            fprintf(stderr, "Invalid local IPv4 address\n");
            free(session);
            return -1;
        }
    } else {
        /* IPv6 */
        session->local_addr.local_addr6.sin6_family = AF_INET6;
        session->local_addr.local_addr6.sin6_port = 0; /* 自動割り当て */
        if (inet_pton(AF_INET6, config->local_addr_str,
                     &session->local_addr.local_addr6.sin6_addr) != 1) {
            fprintf(stderr, "Invalid local IPv6 address\n");
            free(session);
            return -1;
        }
    }
    
    session->keepalive_timer = config->keepalive_timer;
    session->dead_timer = config->dead_timer;
    session->session_id = (uint8_t)(getpid() & 0xFF);
    session->state = PCEP_STATE_IDLE;
    session->stateful_mode = config->stateful;  /* -1=auto, 0=disabled, 1=enabled */
    session->pce_supports_stateful = 0;
    
    pthread_mutex_init(&session->send_lock, NULL);
    
    g_session = session;
    
    const char *stateful_str = (config->stateful == -1) ? "auto-detect" :
                               (config->stateful == 1) ? "enabled" : "disabled";
    printf("PCC initialized (%s, Stateful: %s)\n", 
           config->af_family == AF_INET ? "IPv4" : "IPv6",
           stateful_str);
    return 0;
}

/* PCEに接続 */
int pcc_connect(void)
{
    int ret;
    
    if (!g_session) {
        fprintf(stderr, "PCC not initialized\n");
        return -1;
    }
    
    /* TCP接続 */
    ret = establish_tcp_connection(g_session);
    if (ret < 0)
        return -1;
    
    /* 受信スレッド起動（OPEN送信前に起動してPCEからの応答を受信できるようにする） */
    g_shutdown = 0;
    ret = pthread_create(&recv_thread, NULL, recv_thread_func, g_session);
    if (ret != 0) {
        fprintf(stderr, "pthread_create(recv) failed: %d\n", ret);
        close(g_session->sockfd);
        return -1;
    }

    ret = pthread_create(&keepalive_thread, NULL, keepalive_thread_func, g_session);
    if (ret != 0) {
        fprintf(stderr, "pthread_create(keepalive) failed: %d\n", ret);
        g_shutdown = 1;
        pthread_join(recv_thread, NULL);
        close(g_session->sockfd);
        return -1;
    }
    
    /* 少し待ってから受信スレッドが開始されるのを確認 */
    usleep(100000); /* 100ms */
    
    /* OPEN送信 */
    ret = send_pcep_open(g_session);
    if (ret < 0) {
        close(g_session->sockfd);
        g_shutdown = 1;
        pthread_join(recv_thread, NULL);
        return -1;
    }
    
    return 0;
}

/* Join要求送信 */
int pcc_send_join_request(uint16_t group_id, struct in6_addr *client_addr)
{
    uint8_t buf[512];
    struct pcep_common_header *hdr;
    struct pcep_mgroup_object *mgroup;
    struct pcep_mclient_object *mclient;
    uint8_t *p;
    int msg_len, ret;
    
    if (!g_session || g_session->state != PCEP_STATE_SESSION_UP) {
        fprintf(stderr, "PCEP session not up\n");
        return -1;
    }
    
    memset(buf, 0, sizeof(buf));
    p = buf;
    
    /* PCEPヘッダー */
    hdr = (struct pcep_common_header *)p;
    p += sizeof(struct pcep_common_header);
    
    /* MGROUPオブジェクト */
    mgroup = (struct pcep_mgroup_object *)p;
    mgroup->hdr.object_class = PCEP_OBJ_MGROUP;
    mgroup->hdr.ot_flags = (1 << 4);  /* OT=1 */
    mgroup->hdr.length = htons(sizeof(struct pcep_mgroup_object));
    mgroup->group_id = htons(group_id);
    mgroup->session_id = 0;
    memset(&mgroup->group_addr, 0, sizeof(struct in6_addr));
    mgroup->flags = 0;
    p += sizeof(struct pcep_mgroup_object);
    
    /* MCLIENTオブジェクト */
    mclient = (struct pcep_mclient_object *)p;
    mclient->hdr.object_class = PCEP_OBJ_MCLIENT;
    mclient->hdr.ot_flags = (1 << 4);  /* OT=1 */
    mclient->hdr.length = htons(sizeof(struct pcep_mclient_object));
    memcpy(&mclient->client_addr, client_addr, sizeof(struct in6_addr));
    mclient->priority = 5;
    mclient->qos_class = 1;
    mclient->bandwidth_kbps = htons(1000);
    mclient->latency_ms = htonl(100);
    mclient->reliability = 99;
    p += sizeof(struct pcep_mclient_object);
    
    msg_len = p - buf;
    build_pcep_header(hdr, PCEP_MSG_MCAST_JOIN, msg_len);
    
    pthread_mutex_lock(&g_session->send_lock);
    ret = send(g_session->sockfd, buf, msg_len, 0);
    pthread_mutex_unlock(&g_session->send_lock);
    
    if (ret < 0) {
        perror("send JOIN");
        return -1;
    }
    
    char client_str[64];
    inet_ntop(AF_INET6, client_addr, client_str, sizeof(client_str));
    printf("MCAST_JOIN request sent for group %u, client %s\n", group_id, client_str);
    
    return 0;
}

/* Leave要求送信 */
int pcc_send_leave_request(uint16_t group_id, struct in6_addr *client_addr)
{
    uint8_t buf[512];
    struct pcep_common_header *hdr;
    struct pcep_mgroup_object *mgroup;
    struct pcep_mclient_object *mclient;
    uint8_t *p;
    int msg_len, ret;
    
    if (!g_session || g_session->state != PCEP_STATE_SESSION_UP) {
        fprintf(stderr, "PCEP session not up\n");
        return -1;
    }
    
    memset(buf, 0, sizeof(buf));
    p = buf;
    
    hdr = (struct pcep_common_header *)p;
    p += sizeof(struct pcep_common_header);
    
    mgroup = (struct pcep_mgroup_object *)p;
    mgroup->hdr.object_class = PCEP_OBJ_MGROUP;
    mgroup->hdr.ot_flags = (1 << 4);  /* OT=1 */
    mgroup->hdr.length = htons(sizeof(struct pcep_mgroup_object));
    mgroup->group_id = htons(group_id);
    p += sizeof(struct pcep_mgroup_object);
    
    mclient = (struct pcep_mclient_object *)p;
    mclient->hdr.object_class = PCEP_OBJ_MCLIENT;
    mclient->hdr.ot_flags = (1 << 4);  /* OT=1 */
    mclient->hdr.length = htons(sizeof(struct pcep_mclient_object));
    memcpy(&mclient->client_addr, client_addr, sizeof(struct in6_addr));
    p += sizeof(struct pcep_mclient_object);
    
    msg_len = p - buf;
    build_pcep_header(hdr, PCEP_MSG_MCAST_LEAVE, msg_len);
    
    pthread_mutex_lock(&g_session->send_lock);
    ret = send(g_session->sockfd, buf, msg_len, 0);
    pthread_mutex_unlock(&g_session->send_lock);
    
    if (ret < 0) {
        perror("send LEAVE");
        return -1;
    }
    
    char client_str[64];
    inet_ntop(AF_INET6, client_addr, client_str, sizeof(client_str));
    printf("MCAST_LEAVE request sent for group %u, client %s\n", group_id, client_str);
    
    return 0;
}

/* UDPリスナー起動 */
int pcc_start_udp_listener(void)
{
    struct sockaddr_in6 listen_addr;
    int ret;
    
    /* UDPソケット作成 */
    udp_sockfd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (udp_sockfd < 0) {
        perror("socket (UDP)");
        return -1;
    }
    
    /* バインド */
    memset(&listen_addr, 0, sizeof(listen_addr));
    listen_addr.sin6_family = AF_INET6;
    listen_addr.sin6_port = htons(MCAST_LISTENER_PORT);
    listen_addr.sin6_addr = in6addr_any;
    
    ret = bind(udp_sockfd, (struct sockaddr *)&listen_addr, sizeof(listen_addr));
    if (ret < 0) {
        perror("bind (UDP)");
        close(udp_sockfd);
        udp_sockfd = -1;
        return -1;
    }
    
    printf("UDP listener bound to port %d\n", MCAST_LISTENER_PORT);
    
    /* リスナースレッド起動 */
    ret = pthread_create(&udp_listener_thread, NULL, udp_listener_thread_func, NULL);
    if (ret != 0) {
        fprintf(stderr, "pthread_create (UDP listener) failed: %d\n", ret);
        close(udp_sockfd);
        udp_sockfd = -1;
        return -1;
    }
    
    printf("UDP listener thread started\n");
    return 0;
}

/* クリーンアップ */
int pcc_cleanup(void)
{
    if (!g_session)
        return 0;
    
    g_shutdown = 1;
    
    /* UDPリスナー停止 */
    if (udp_sockfd >= 0) {
        close(udp_sockfd);
        pthread_join(udp_listener_thread, NULL);
        udp_sockfd = -1;
    }
    
    if (g_session->sockfd >= 0) {
        close(g_session->sockfd);
    }
    
    pthread_join(recv_thread, NULL);
    pthread_join(keepalive_thread, NULL);
    pthread_mutex_destroy(&g_session->send_lock);
    
    free(g_session);
    g_session = NULL;
    
    printf("PCC cleaned up\n");
    return 0;
}