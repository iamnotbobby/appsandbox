#ifndef NET_POPUP_H
#define NET_POPUP_H

#include <windows.h>
#include "netgate.h"

void net_popup_refresh(HINSTANCE instance);
void net_popup_enable(BOOL on);
void net_popup_destroy(void);
BOOL net_popup_verdict(const NetGateRequest *request, wchar_t *text, size_t cap);

#endif
