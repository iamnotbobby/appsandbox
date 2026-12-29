#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include "net_folder.h"

#pragma comment(lib, "advapi32.lib")

#define SUBFOLDER L"App Sandbox network"
#define LONGEST_NAME_INSIDE L"\\" SUBFOLDER L"\\captures\\0000-00-00-000000-vm-0000000000000000.flow"
#define MAX_PICKED (MAX_PATH - (int)ARRAYSIZE(LONGEST_NAME_INSIDE))

static SRWLOCK g_folder_lock = SRWLOCK_INIT;
static wchar_t g_folder[MAX_PATH];

void net_folder_default(const wchar_t *file, wchar_t *out, size_t cap)
{
    wchar_t base[MAX_PATH]; DWORD n = GetEnvironmentVariableW(L"ProgramData", base, MAX_PATH);
    if (!n || n > 100) wcscpy_s(base, MAX_PATH, L"C:\\ProgramData");
    swprintf_s(out, cap, L"%s\\AppSandbox%s%s", base, *file ? L"\\" : L"", file);
}

void net_folder_set(const wchar_t *dir)
{
    AcquireSRWLockExclusive(&g_folder_lock); wcscpy_s(g_folder, MAX_PATH, dir); ReleaseSRWLockExclusive(&g_folder_lock);
}

BOOL net_folder_get(wchar_t *out, size_t cap)
{
    BOOL custom;
    AcquireSRWLockShared(&g_folder_lock);
    custom = g_folder[0] != 0;
    if (custom) wcscpy_s(out, cap, g_folder);
    ReleaseSRWLockShared(&g_folder_lock);
    if (!custom) net_folder_default(L"", out, cap);
    return custom;
}

BOOL net_folder_file(const wchar_t *file, wchar_t *out, size_t cap)
{
    wchar_t dir[MAX_PATH];
    net_folder_get(dir, MAX_PATH);
    return _snwprintf_s(out, cap, _TRUNCATE, L"%s\\%s", dir, file) > 0;
}

void net_folder_load(void)
{
    wchar_t dir[MAX_PATH] = L""; DWORD size = sizeof(dir);
    if (RegGetValueW(NET_FOLDER_ADMIN_ONLY_ROOT, NET_FOLDER_KEY, L"NetworkFolder", RRF_RT_REG_SZ, NULL, dir, &size)) dir[0] = 0;
    net_folder_set(dir);
}

BOOL net_folder_store(void)
{
    wchar_t dir[MAX_PATH]; LSTATUS r;
    if (net_folder_get(dir, MAX_PATH)) return !RegSetKeyValueW(NET_FOLDER_ADMIN_ONLY_ROOT, NET_FOLDER_KEY, L"NetworkFolder", REG_SZ, dir, (DWORD)(wcslen(dir) + 1) * sizeof(wchar_t));
    r = RegDeleteKeyValueW(NET_FOLDER_ADMIN_ONLY_ROOT, NET_FOLDER_KEY, L"NetworkFolder");
    return !r || r == ERROR_FILE_NOT_FOUND;
}

static BOOL owned_by_administrators(const wchar_t *dir)
{
    PSID owner; PSECURITY_DESCRIPTOR sd = NULL; DWORD a = GetFileAttributesW(dir); BOOL ok;
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY) || a & FILE_ATTRIBUTE_REPARSE_POINT) return FALSE;
    if (GetNamedSecurityInfoW(dir, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, NULL, NULL, NULL, &sd)) return FALSE;
    ok = IsWellKnownSid(owner, WinBuiltinAdministratorsSid) || IsWellKnownSid(owner, WinLocalSystemSid);
    LocalFree(sd);
    return ok;
}

BOOL net_folder_ready(void)
{
    wchar_t dir[MAX_PATH];
    return !net_folder_get(dir, MAX_PATH) || owned_by_administrators(dir);
}

DWORD net_folder_protect(const wchar_t *dir, const wchar_t *aces)
{
    wchar_t sddl[512]; SECURITY_ATTRIBUTES sa = { sizeof(sa) }; PSID owner; PACL acl; BOOL a, b; DWORD r = 0;
    swprintf_s(sddl, 512, L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)%s", aces);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL)) return GetLastError();
    if (!CreateDirectoryW(dir, &sa) && (r = GetLastError()) == ERROR_ALREADY_EXISTS) {
        GetSecurityDescriptorDacl(sa.lpSecurityDescriptor, &a, &acl, &b); GetSecurityDescriptorOwner(sa.lpSecurityDescriptor, &owner, &b);
        /* Keep these as two calls. In one, files owned by someone else keep their old access. */
        r = GetFileAttributesW(dir) & FILE_ATTRIBUTE_REPARSE_POINT ? ERROR_REPARSE_POINT_ENCOUNTERED :
            SetNamedSecurityInfoW((wchar_t *)dir, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, owner, NULL, NULL, NULL);
        if (!r) r = SetNamedSecurityInfoW((wchar_t *)dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL);
    }
    LocalFree(sa.lpSecurityDescriptor);
    return r;
}

wchar_t *net_folder_user(void)
{
    HANDLE token; BYTE user[256]; DWORD n; wchar_t *text = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return NULL;
    if (GetTokenInformation(token, TokenUser, user, sizeof(user), &n)) ConvertSidToStringSidW(((TOKEN_USER *)user)->User.Sid, &text);
    CloseHandle(token);
    return text;
}

BOOL net_folder_prepare(const wchar_t *picked, wchar_t dir[MAX_PATH], wchar_t *problem, size_t cap)
{
    wchar_t normal[MAX_PATH], root[MAX_PATH], aces[200], *me; const wchar_t *last; size_t n; UINT type; DWORD flags = 0, r;
    dir[0] = 0;
    net_folder_default(L"", normal, MAX_PATH);
    if (!picked || !_wcsicmp(picked, normal)) return TRUE;
    n = wcslen(picked);
    if (n > MAX_PICKED) { wcscpy_s(problem, cap, L"That path is too long."); return FALSE; }
    type = GetVolumePathNameW(picked, root, MAX_PATH) ? GetDriveTypeW(root) : DRIVE_UNKNOWN;
    if (picked[1] != L':' || (type != DRIVE_FIXED && type != DRIVE_REMOVABLE)) { wcscpy_s(problem, cap, L"Pick a folder on this PC."); return FALSE; }
    if (!GetVolumeInformationW(root, NULL, 0, NULL, NULL, &flags, NULL, 0) || !(flags & FILE_PERSISTENT_ACLS)) { wcscpy_s(problem, cap, L"Pick an NTFS drive."); return FALSE; }
    last = wcsrchr(picked, L'\\');
    if (last && !_wcsicmp(last + 1, SUBFOLDER)) wcscpy_s(dir, MAX_PATH, picked);
    else swprintf_s(dir, MAX_PATH, L"%s%s" SUBFOLDER, picked, picked[n - 1] == L'\\' ? L"" : L"\\");
    if (GetFileAttributesW(dir) != INVALID_FILE_ATTRIBUTES && !owned_by_administrators(dir)) { wcscpy_s(problem, cap, L"There's already a folder named " SUBFOLDER L" there that App Sandbox didn't make."); return FALSE; }
    if (!(me = net_folder_user())) { wcscpy_s(problem, cap, L"Couldn't tell who's signed in."); return FALSE; }
    swprintf_s(aces, 200, L"(A;OICI;FRFX;;;%s)", me);
    LocalFree(me);
    r = net_folder_protect(dir, aces);
    if (r) swprintf_s(problem, cap, L"Couldn't use that folder (0x%08X).", r);
    return !r;
}
