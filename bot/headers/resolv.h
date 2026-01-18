#pragma once

#include "includes.h"

struct resolv_entries {
    uint8_t addrs_len;
    ipv4_t *addrs;
};

#define DOMAIN_COUNT 5

struct resolv_entries *resolv_lookup_multi(void);
void resolv_domain_to_hostname(char *, char *);
struct resolv_entries *resolv_lookup(char *);
void resolv_entries_free(struct resolv_entries *);

