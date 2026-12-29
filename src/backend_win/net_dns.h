#ifndef NET_DNS_H
#define NET_DNS_H

#include <windows.h>

void net_dns_serve(UINT32 gateway, BOOL (*keep_going)(const void *), const void *context);
BOOL net_dns_running(void);
int  net_dns_question(const BYTE *packet, int len, int *type);
BOOL net_dns_without_addresses(const BYTE *reply, int len, int *len_without_additional);
int  net_dns_build(const BYTE *query, int question_end, int rcode, const UINT32 *ips, int count, BYTE *out, int cap);

#endif
