#ifndef NET_LAN_H
#define NET_LAN_H

#include <windows.h>
#include "netgate.h"

typedef struct {
    UINT64 vm;
    UINT32 vm_ip;
    int    vm_port, pc_port;
    BOOL   udp;
    UINT32 devices[8];
    int    device_count;
} LanForward;

BOOL net_lan_update(const LanForward *want, int count);
int  net_lan_state(UINT64 vm, int vm_port, BOOL udp);
BOOL net_lan_address(BOOL vpn, wchar_t out[16]);
int  net_lan_seen(NetGateSeen *out, int cap);
void net_lan_news(void);

#endif
