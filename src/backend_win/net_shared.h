#ifndef NET_SHARED_H
#define NET_SHARED_H

#include <windows.h>

#define HELPER_PORT  47811
#define IP4(a,b,c,d) (((UINT32)(a) << 24) | ((UINT32)(b) << 16) | ((UINT32)(c) << 8) | (UINT32)(d))

typedef struct { UINT32 lo, hi; } Range;

#define HOME_RANGES {IP4(10,0,0,0),IP4(10,255,255,255)}, {IP4(172,16,0,0),IP4(172,31,255,255)}, {IP4(192,168,0,0),IP4(192,168,255,255)}
#define VPN_PEER_RANGE {IP4(100,64,0,0),IP4(100,127,255,255)}
static const Range DEVICE_NETS[] = { HOME_RANGES, VPN_PEER_RANGE };

/* Keep sorted. The gaps between them are the internet. */
#define LOCAL_RANGES \
    {IP4(0,0,0,0),IP4(0,255,255,255)}, {IP4(10,0,0,0),IP4(10,255,255,255)}, {IP4(100,64,0,0),IP4(100,127,255,255)}, \
    {IP4(127,0,0,0),IP4(127,255,255,255)}, {IP4(169,254,0,0),IP4(169,254,255,255)}, {IP4(172,16,0,0),IP4(172,31,255,255)}, \
    {IP4(192,168,0,0),IP4(192,168,255,255)}, {IP4(198,18,0,0),IP4(198,19,255,255)}, {IP4(224,0,0,0),IP4(255,255,255,254)}

#endif
