// SPDX-License-Identifier: MIT
#ifndef SRV6_PCC_H
#define SRV6_PCC_H

#include <stdint.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <time.h>
#include <pthread.h>
#include <signal.h>

/* Global shutdown flag - shared between main and threads */
extern volatile sig_atomic_t g_shutdown;

/* バージョン情報 */
#define SRV6_PCC_VERSION "0.1.0"

/* 定数 */
#define MAX_SID_LIST_SIZE 32
#define MAX_GROUP_CLIENTS 256
#define PCEP_DEFAULT_PORT 4189

/* マルチキャストグループ情報 */
struct multicast_group {
    uint16_t group_id;
    struct in6_addr group_addr;
    struct in6_addr source_addr;
    int client_count;
    struct client_entry *clients;
};

/* クライアントエントリ */
struct client_entry {
    struct in6_addr client_addr;
    struct in6_addr *sid_list;
    int sid_count;
    uint8_t qos_class;
    uint8_t priority;
    time_t join_time;
    struct client_entry *next;
};

/* End.Replicate設定 */
struct end_replicate_config {
    struct in6_addr local_sid;
    uint16_t session_id;
    uint16_t group_id;
    uint8_t flags;
    struct destination_entry *destinations;
    int dest_count;
};

/* 宛先エントリ */
struct destination_entry {
    struct in6_addr dest_addr;
    struct in6_addr *sid_list;
    int sid_count;
    struct destination_entry *next;
};

/* PCC設定 */
struct pcc_config {
    char pce_addr_str[64];          /* PCEアドレス文字列 (IPv4/IPv6) */
    uint16_t pce_port;
    char local_addr_str[64];        /* ローカルアドレス文字列 (IPv4/IPv6) */
    uint8_t keepalive_timer;
    uint8_t dead_timer;
    int stateful;                   /* -1: auto-detect, 0: disabled, 1: enabled */
    char *config_file;
    int af_family;                  /* AF_INET or AF_INET6 */
};

/* 関数プロトタイプ */
int pcc_init(struct pcc_config *config);
int pcc_connect(void);
int pcc_start_udp_listener(void);
int pcc_send_join_request(uint16_t group_id, struct in6_addr *client_addr);
int pcc_send_leave_request(uint16_t group_id, struct in6_addr *client_addr);
int pcc_send_raw(const uint8_t *buf, int len);  /* generic send (thread-safe) */
int pcc_cleanup(void);

#endif /* SRV6_PCC_H */