// SPDX-License-Identifier: MIT
#ifndef PCEP_CLIENT_H
#define PCEP_CLIENT_H

#include "../types/common.h"

int process_mcast_update(struct pcep_session *session, uint8_t *buf, int len);

#endif