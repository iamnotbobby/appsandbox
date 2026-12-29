#ifndef NET_UI_H
#define NET_UI_H

#include <windows.h>

#define WM_NETGATE_CHANGED (WM_APP + 40)
#define NET_UI_TRAY_BASE   1000

void net_ui_init(HWND hwnd);
void net_ui_destroy(void);
void net_ui_refresh(void);
void net_ui_vm_name(const wchar_t *address, wchar_t *name, size_t cap);
void net_ui_send_state(void);
BOOL net_ui_action(const wchar_t *action, const wchar_t *json);
void net_ui_tray(HMENU menu, const MENUINFO *style, BOOL (*append)(HMENU, UINT_PTR, const wchar_t *, UINT));
BOOL net_ui_tray_command(int cmd);

#endif
