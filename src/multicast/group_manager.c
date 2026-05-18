// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <time.h>
#include "group_manager.h"

/* Internal client node */
struct mc_client_node {
    struct in6_addr        addr;
    uint8_t                priority;
    uint8_t                qos_class;
    time_t                 join_time;
    struct mc_client_node *next;
};

/* Internal group node */
struct mc_group_node {
    uint16_t               group_id;
    int                    client_count;
    struct mc_client_node *clients;
    struct mc_group_node  *next;
};

static struct mc_group_node *g_groups = NULL;
static pthread_mutex_t       g_mutex  = PTHREAD_MUTEX_INITIALIZER;

int group_manager_init(void)
{
    pthread_mutex_lock(&g_mutex);
    g_groups = NULL;
    pthread_mutex_unlock(&g_mutex);
    return 0;
}

void group_manager_cleanup(void)
{
    pthread_mutex_lock(&g_mutex);
    struct mc_group_node *grp = g_groups;
    while (grp) {
        struct mc_client_node *cli = grp->clients;
        while (cli) {
            struct mc_client_node *nc = cli->next;
            free(cli);
            cli = nc;
        }
        struct mc_group_node *ng = grp->next;
        free(grp);
        grp = ng;
    }
    g_groups = NULL;
    pthread_mutex_unlock(&g_mutex);
}

/* Caller must hold g_mutex */
static struct mc_group_node *find_group(uint16_t group_id)
{
    struct mc_group_node *g = g_groups;
    while (g) {
        if (g->group_id == group_id) return g;
        g = g->next;
    }
    return NULL;
}

/* Caller must hold g_mutex */
static struct mc_group_node *get_or_create_group(uint16_t group_id)
{
    struct mc_group_node *g = find_group(group_id);
    if (g) return g;
    g = calloc(1, sizeof(*g));
    if (!g) return NULL;
    g->group_id = group_id;
    g->next     = g_groups;
    g_groups    = g;
    return g;
}

int group_manager_add_client(uint16_t group_id,
                             const struct in6_addr *client_addr,
                             uint8_t priority, uint8_t qos_class)
{
    pthread_mutex_lock(&g_mutex);
    struct mc_group_node *grp = get_or_create_group(group_id);
    if (!grp) {
        pthread_mutex_unlock(&g_mutex);
        return -1;
    }

    /* Check duplicate */
    struct mc_client_node *cli = grp->clients;
    while (cli) {
        if (memcmp(&cli->addr, client_addr, sizeof(*client_addr)) == 0) {
            pthread_mutex_unlock(&g_mutex);
            return 1; /* already exists */
        }
        cli = cli->next;
    }

    cli = calloc(1, sizeof(*cli));
    if (!cli) {
        pthread_mutex_unlock(&g_mutex);
        return -1;
    }
    memcpy(&cli->addr, client_addr, sizeof(*client_addr));
    cli->priority  = priority;
    cli->qos_class = qos_class;
    cli->join_time = time(NULL);
    cli->next      = grp->clients;
    grp->clients   = cli;
    grp->client_count++;

    char addr_str[64];
    inet_ntop(AF_INET6, client_addr, addr_str, sizeof(addr_str));
    printf("[group_mgr] Added %s to group %u (total=%d)\n",
           addr_str, group_id, grp->client_count);

    pthread_mutex_unlock(&g_mutex);
    return 0;
}

int group_manager_remove_client(uint16_t group_id,
                                const struct in6_addr *client_addr)
{
    pthread_mutex_lock(&g_mutex);
    struct mc_group_node *grp = find_group(group_id);
    if (!grp) {
        pthread_mutex_unlock(&g_mutex);
        return 1;
    }

    struct mc_client_node **pp = &grp->clients;
    while (*pp) {
        if (memcmp(&(*pp)->addr, client_addr, sizeof(*client_addr)) == 0) {
            struct mc_client_node *found = *pp;
            *pp = found->next;
            grp->client_count--;
            char addr_str[64];
            inet_ntop(AF_INET6, client_addr, addr_str, sizeof(addr_str));
            printf("[group_mgr] Removed %s from group %u (total=%d)\n",
                   addr_str, group_id, grp->client_count);
            free(found);
            pthread_mutex_unlock(&g_mutex);
            return 0;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&g_mutex);
    return 1; /* not found */
}

bool group_manager_client_exists(uint16_t group_id,
                                 const struct in6_addr *client_addr)
{
    bool found = false;
    pthread_mutex_lock(&g_mutex);
    struct mc_group_node *grp = find_group(group_id);
    if (grp) {
        struct mc_client_node *cli = grp->clients;
        while (cli) {
            if (memcmp(&cli->addr, client_addr, sizeof(*client_addr)) == 0) {
                found = true;
                break;
            }
            cli = cli->next;
        }
    }
    pthread_mutex_unlock(&g_mutex);
    return found;
}

int group_manager_get_client_count(uint16_t group_id)
{
    int count;
    pthread_mutex_lock(&g_mutex);
    struct mc_group_node *grp = find_group(group_id);
    count = grp ? grp->client_count : -1;
    pthread_mutex_unlock(&g_mutex);
    return count;
}

void group_manager_print_status(void)
{
    pthread_mutex_lock(&g_mutex);
    printf("=== Group Manager Status ===\n");
    struct mc_group_node *grp = g_groups;
    if (!grp) {
        printf("  (no groups)\n");
    }
    while (grp) {
        printf("  Group %u: %d client(s)\n", grp->group_id, grp->client_count);
        struct mc_client_node *cli = grp->clients;
        while (cli) {
            char addr_str[64];
            inet_ntop(AF_INET6, &cli->addr, addr_str, sizeof(addr_str));
            printf("    - %s (pri=%u qos=%u)\n",
                   addr_str, cli->priority, cli->qos_class);
            cli = cli->next;
        }
        grp = grp->next;
    }
    printf("============================\n");
    pthread_mutex_unlock(&g_mutex);
}

void group_manager_foreach_client(group_client_cb cb, void *userdata)
{
    pthread_mutex_lock(&g_mutex);
    struct mc_group_node *grp = g_groups;
    while (grp) {
        struct mc_client_node *cli = grp->clients;
        while (cli) {
            cb(grp->group_id, &cli->addr,
               cli->priority, cli->qos_class, userdata);
            cli = cli->next;
        }
        grp = grp->next;
    }
    pthread_mutex_unlock(&g_mutex);
}
