#ifndef NET_FOLDER_H
#define NET_FOLDER_H

#include <windows.h>

#ifndef NET_FOLDER_ADMIN_ONLY_ROOT
#define NET_FOLDER_ADMIN_ONLY_ROOT HKEY_LOCAL_MACHINE
#define NET_FOLDER_KEY  L"SOFTWARE\\AppSandbox"
#endif

void net_folder_load(void);
void net_folder_default(const wchar_t *file, wchar_t *out, size_t cap);
BOOL net_folder_get(wchar_t *out, size_t cap);
BOOL net_folder_file(const wchar_t *file, wchar_t *out, size_t cap);
BOOL net_folder_ready(void);
BOOL net_folder_prepare(const wchar_t *picked, wchar_t dir[MAX_PATH], wchar_t *problem, size_t cap);
void net_folder_set(const wchar_t *dir);
BOOL net_folder_store(void);

DWORD net_folder_protect(const wchar_t *dir, const wchar_t *aces);
wchar_t *net_folder_user(void);

#endif
