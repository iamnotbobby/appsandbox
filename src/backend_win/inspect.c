#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <aclapi.h>
#include <sddl.h>
#include <lm.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include "inspect.h"
#include "net_folder.h"
#include "net_shared.h"
#include "ui.h"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "rpcrt4.lib")

#define ACCOUNT      L"AppSandboxInspect" /* and a number: Windows allows 20 characters */
#define ACCOUNT_NOTE L"Temporary account of App Sandbox's traffic inspection"
#define MAX_RANGES   80
#define MAX_RUNS     32
#define FIRST_TUNNEL_PORT 47820
#define VM_FOLDER    L"inspect\\vm-%016llx"

DEFINE_SHIELD_SUBLAYER;

static const Range LOCAL[] = { LOCAL_RANGES, {IP4(255,255,255,255),IP4(255,255,255,255)} };

static const wchar_t SCRIPT[] =
L"import asyncio, ipaddress, os, pathlib, re, shutil, json\n"
L"from mitmproxy import certs, ctx\n"
L"import mitmproxy_rs\n"
L"PIPE, PASSWORD, DATA, HOST = r'%ls', '%ls', pathlib.Path(r'%ls'), '%ls'\n"
L"NAME_SERVER = (HOST.split(':')[0], 53)\n"
L"pipe = None\n"
L"def ask(line):\n"
L"    try:\n"
L"        pipe.write(line.encode('ascii', 'replace') + b'\\n')\n"
L"        answer = pipe.readline().strip().decode()\n"
L"        if answer: return answer\n"
L"    except Exception: pass\n"
L"    os._exit(3)\n"
L"def load(loader):\n"
L"    global pipe\n"
L"    try: pipe = open(PIPE, 'r+b', buffering=0)\n"
L"    except OSError: os._exit(4)\n"
L"    ctx.options.update(web_password=PASSWORD)\n"
L"# curl and others need a revocation check. mitmproxy answers this address itself.\n"
L"plain_get_cert = certs.CertStore.get_cert\n"
L"def get_cert(self, cn, sans, organization=None, crl_url=None):\n"
L"    return plain_get_cert(self, cn, sans, organization, f'http://10.0.0.53/mitmproxy-{self.default_ca.serial}.crl')\n"
L"certs.CertStore.get_cert = get_cert\n"
L"async def alive():\n"
L"    while True:\n"
L"        ask('PING'); await asyncio.sleep(2)\n"
L"async def running():\n"
L"    global task\n"
L"    try:\n"
L"        for _ in range(50):\n"
L"            if (DATA / 'wg.conf').exists() and (DATA / 'mitmproxy-ca-cert.cer').exists(): break\n"
L"            await asyncio.sleep(.1)\n"
L"        keys = json.loads((DATA / 'wg.conf').read_text()); setup = DATA / 'vm-setup'\n"
L"        (setup / 'AppSandbox.conf').write_text('[Interface]\\nPrivateKey = ' + keys['client_key'] + '\\nAddress = 10.0.0.1/32\\nDNS = 10.0.0.53\\n\\n[Peer]\\nPublicKey = '\n"
L"            + mitmproxy_rs.wireguard.pubkey(keys['server_key']) + '\\nAllowedIPs = 0.0.0.0/1, 128.0.0.0/1\\nEndpoint = ' + HOST + '\\n')\n"
L"        shutil.copyfile(DATA / 'mitmproxy-ca-cert.cer', setup / 'ca.cer')\n"
L"    except Exception as e: ask('FAIL ' + repr(e)[:200].replace('\\n', ' ')); os._exit(5)\n"
L"    ask('READY'); task = asyncio.create_task(alive())\n"
L"def dns_response(flow):\n"
L"    ips = [str(a.ipv4_address) for a in flow.response.answers if a.type == 1][:32] if flow.response else []\n"
L"    if ips and flow.request.questions: ask('NAME ' + flow.request.questions[0].name.lower() + ' ' + ','.join(ips))\n"
L"def is_public(address):\n"
L"    try: return ipaddress.ip_address(address).version == 4 and ipaddress.ip_address(address).is_global\n"
L"    except ValueError: return False\n"
L"def site_name(text):\n"
L"    name = re.sub(r':[0-9]*$', '', text.strip().lower()).rstrip('.')\n"
L"    if not name: return ''\n"
L"    try: ipaddress.ip_address(name.strip('[]')); return ''\n"
L"    except ValueError: return name if len(name) < 254 and re.fullmatch('[a-z0-9_-]+([.][a-z0-9_-]+)+', name) else '?'\n"
L"async def refusal(client, server, name):\n"
L"    for _ in range(60):\n"
L"        answer = ask('ASK %%s %%s %%d %%d %%s' %% (server.transport_protocol, *server.address[:2], client.peername[1], name or '-'))\n"
L"        if answer == 'ALLOW': return\n"
L"        if answer != 'WAIT': return 'blocked'\n"
L"        await asyncio.sleep(.5)\n"
L"    return 'no answer in time'\n"
L"async def server_connect(data):\n"
L"    if data.server.transport_protocol == 'udp' and data.server.address[:2] == NAME_SERVER: return\n"
L"    problem = await refusal(data.client, data.server, site_name(data.client.sni or '')) if is_public(data.server.address[0]) else 'local addresses are blocked'\n"
L"    if problem: data.server.error = 'App Sandbox: ' + problem\n"
L"allowed_names = {}\n"
L"async def requestheaders(flow):\n"
L"    if not is_public(flow.server_conn.address[0]): return\n"
L"    names = {site_name(text) for text in [flow.request.authority, *flow.request.headers.get_all('Host')]} - {''}\n"
L"    allowed = allowed_names.setdefault(flow.client_conn.id, set())\n"
L"    for name in names - allowed:\n"
L"        if await refusal(flow.client_conn, flow.server_conn, name):\n"
L"            if flow.killable: flow.kill()\n"
L"            return\n"
L"        allowed.add(name)\n"
L"def client_disconnected(client): allowed_names.pop(client.id, None)\n";

static SRWLOCK g_lock = SRWLOCK_INIT;
typedef struct { UINT64 vm; InspectStatus status; HANDLE thread, stop; } Run;
static Run g_runs[MAX_RUNS]; static BOOL g_ready;
static SRWLOCK g_port_lock = SRWLOCK_INIT;

typedef struct {
    Run *run; UINT64 vm; UINT32 ip; int port; GUID sublayer;
    wchar_t account_name[21], capture[MAX_PATH];
    wchar_t dir[MAX_PATH], data[MAX_PATH], pipe_name[96], account_pass[40], page_pass[40], sid[128];
    BYTE sid_bytes[SECURITY_MAX_SID_SIZE]; PSECURITY_DESCRIPTOR who; ULONG who_size;
    int page_port; HANDLE pipe, io, process, engine; UINT64 starting_filter;
    BOOL account, tunnel, setup_files_only, save; wchar_t problem[256], setup[MAX_PATH];
} Session;

static void set_state(int state, const Session *s)
{
    AcquireSRWLockExclusive(&g_lock);
    s->run->status.state = state;
    s->run->status.url[0] = 0;
    if (state == INSPECT_ON) swprintf_s(s->run->status.url, ARRAYSIZE(s->run->status.url), L"http://127.0.0.1:%d/?token=%s", s->page_port, s->page_pass);
    if (state == INSPECT_OFF) {
        wcscpy_s(s->run->status.problem, ARRAYSIZE(s->run->status.problem), s->problem);
        wcscpy_s(s->run->status.setup, ARRAYSIZE(s->run->status.setup), s->setup);
    }
    ReleaseSRWLockExclusive(&g_lock);
    netgate_notify();
}

static BOOL fail(Session *s, const wchar_t *text, DWORD code)
{
    if (code) swprintf_s(s->problem, ARRAYSIZE(s->problem), L"%s (0x%08X)", text, code);
    else wcscpy_s(s->problem, ARRAYSIZE(s->problem), text);
    return FALSE;
}

static BOOL random_text(wchar_t *out, int digits)
{
    BYTE b[32];
    if (BCryptGenRandom(NULL, b, digits / 2, BCRYPT_USE_SYSTEM_PREFERRED_RNG)) return FALSE;
    for (int i = 0; i < digits / 2; i++) swprintf_s(out + i * 2, 3, L"%02x", b[i]);
    return TRUE;
}

static BOOL helper(UINT32 ip, const char *command, char *reply, int cap)
{
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP); SOCKADDR_IN a = {0}; u_long on = 1; int n, len = 0; fd_set f; struct timeval tv = { 4, 0 }; DWORD wait = 20000;
    reply[0] = 0;
    if (c == INVALID_SOCKET) return FALSE;
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(ip); a.sin_port = htons(HELPER_PORT);
    ioctlsocket(c, FIONBIO, &on); connect(c, (SOCKADDR *)&a, sizeof(a));
    FD_ZERO(&f); FD_SET(c, &f);
    if (select(0, NULL, &f, NULL, &tv) != 1) { closesocket(c); return FALSE; }
    on = 0; ioctlsocket(c, FIONBIO, &on); setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&wait, sizeof(wait));
    n = (int)strlen(command);
    if (send(c, command, n, 0) == n)
        while (len < cap - 1 && !memchr(reply, '\n', len) && (n = recv(c, reply + len, cap - 1 - len, 0)) > 0) len += n;
    closesocket(c);
    reply[len] = 0;
    reply[strcspn(reply, "\r\n")] = 0;
    return len > 0;
}

static void delete_account(const wchar_t *name)
{
    USER_INFO_1 *u = NULL;
    if (NetUserGetInfo(NULL, name, 1, (BYTE **)&u) == NERR_Success) {
        if (u->usri1_comment && !wcscmp(u->usri1_comment, ACCOUNT_NOTE)) NetUserDel(NULL, name);
        NetApiBufferFree(u);
    }
}

static void hide_account_from_sign_in(const wchar_t *name)
{
    DWORD shown = 0;
    RegSetKeyValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\SpecialAccounts\\UserList", name, REG_DWORD, &shown, sizeof(shown));
}

static BOOL make_account(Session *s)
{
    USER_INFO_1 u = {0}; DWORD r, size = sizeof(s->sid_bytes), dl = 256; wchar_t dom[256], sddl[200], *text; SID_NAME_USE use;
    swprintf_s(s->account_name, ARRAYSIZE(s->account_name), ACCOUNT L"%d", s->port - FIRST_TUNNEL_PORT);
    delete_account(s->account_name);
    wcscpy_s(s->account_pass, 40, L"aA1-");
    if (!random_text(s->account_pass + 4, 32) || !random_text(s->page_pass, 32)) return fail(s, L"Couldn't start mitmproxy", 0);
    u.usri1_name = s->account_name; u.usri1_password = s->account_pass; u.usri1_priv = USER_PRIV_USER; u.usri1_comment = ACCOUNT_NOTE;
    u.usri1_flags = UF_SCRIPT | UF_NORMAL_ACCOUNT | UF_PASSWD_CANT_CHANGE | UF_DONT_EXPIRE_PASSWD;
    hide_account_from_sign_in(s->account_name);
    r = NetUserAdd(NULL, 1, (BYTE *)&u, NULL);
    if (r) return fail(s, L"Couldn't set up the Inspect account", r);
    s->account = TRUE;
    if (!LookupAccountNameW(NULL, s->account_name, s->sid_bytes, &size, dom, &dl, &use) || !ConvertSidToStringSidW(s->sid_bytes, &text)) return fail(s, L"Couldn't set up the Inspect account", GetLastError());
    wcscpy_s(s->sid, 128, text); LocalFree(text);
    swprintf_s(sddl, 200, L"O:LSD:(A;;CC;;;%s)", s->sid);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &s->who, &s->who_size)) return fail(s, L"Couldn't set up the Inspect account", GetLastError());
    return TRUE;
}

static int read_port(const wchar_t *folder)
{
    wchar_t path[MAX_PATH]; FILE *f = NULL; int port = 0;
    if (_snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\port.txt", folder) < 0 || _wfopen_s(&f, path, L"r") || !f) return 0;
    if (fscanf_s(f, "%d", &port) != 1 || port < FIRST_TUNNEL_PORT || port >= FIRST_TUNNEL_PORT + MAX_RUNS) port = 0;
    fclose(f);
    return port;
}

static BOOL reuse_or_choose_port(Session *s)
{
    wchar_t root[MAX_PATH], path[MAX_PATH]; WIN32_FIND_DATAW d; HANDLE find; UINT32 taken = 0; FILE *f = NULL; BOOL ok;
    if ((s->port = read_port(s->dir)) != 0) return TRUE;
    AcquireSRWLockExclusive(&g_port_lock);
    net_folder_default(L"inspect", root, MAX_PATH); swprintf_s(path, MAX_PATH, L"%s\\vm-*", root);
    find = FindFirstFileW(path, &d);
    if (find != INVALID_HANDLE_VALUE) {
        do { int port; swprintf_s(path, MAX_PATH, L"%s\\%s", root, d.cFileName); if ((port = read_port(path)) != 0) taken |= 1u << (port - FIRST_TUNNEL_PORT); } while (FindNextFileW(find, &d));
        FindClose(find);
    }
    swprintf_s(path, MAX_PATH, L"%s\\data\\wg.conf", root);
    if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) taken |= 1;
    for (int i = 0; i < MAX_RUNS && !s->port; i++) if (!(taken & 1u << i)) s->port = FIRST_TUNNEL_PORT + i;
    swprintf_s(path, MAX_PATH, L"%s\\port.txt", s->dir);
    ok = s->port && !_wfopen_s(&f, path, L"w") && f && fprintf(f, "%d", s->port) > 0;
    if (f && fclose(f)) ok = FALSE;
    ReleaseSRWLockExclusive(&g_port_lock);
    return ok ? TRUE : fail(s, s->port ? L"Couldn't prepare the Inspect folder" : L"Inspect is already set up for too many VMs", 0);
}

static BOOL migrate_shared_keys(Session *s)
{
    wchar_t old[MAX_PATH], from[MAX_PATH], to[MAX_PATH]; WIN32_FIND_DATAW d; HANDLE find; BOOL ok = TRUE; FILE *f = NULL;
    net_folder_default(L"inspect\\data", old, MAX_PATH); swprintf_s(from, MAX_PATH, L"%s\\mitmproxy-*", old);
    find = FindFirstFileW(from, &d);
    if (find != INVALID_HANDLE_VALUE) {
        do { swprintf_s(from, MAX_PATH, L"%s\\%s", old, d.cFileName); swprintf_s(to, MAX_PATH, L"%s\\%s", s->data, d.cFileName); if (!MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING)) ok = FALSE; } while (FindNextFileW(find, &d));
        FindClose(find);
    }
    swprintf_s(to, MAX_PATH, L"%s\\port.txt", s->dir);
    ok = ok && !_wfopen_s(&f, to, L"w") && f && fprintf(f, "%d", FIRST_TUNNEL_PORT) > 0;
    if (f && fclose(f)) ok = FALSE;
    swprintf_s(from, MAX_PATH, L"%s\\wg.conf", old); swprintf_s(to, MAX_PATH, L"%s\\wg.conf", s->data);
    return ok && MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING) ? TRUE : fail(s, L"Couldn't prepare the Inspect folder", GetLastError());
}

static BOOL find_setup(Session *s)
{
    wchar_t keys[MAX_PATH], shared[MAX_PATH], name[40], root[MAX_PATH]; DWORD r;
    net_folder_default(L"inspect", root, MAX_PATH);
    swprintf_s(name, 40, VM_FOLDER, s->vm); net_folder_default(name, s->dir, MAX_PATH);
    swprintf_s(s->data, MAX_PATH, L"%s\\data", s->dir); swprintf_s(keys, MAX_PATH, L"%s\\wg.conf", s->data);
    if ((r = net_folder_protect(root, L"")) != 0 || (r = net_folder_protect(s->dir, L"")) != 0 || (r = net_folder_protect(s->data, L"")) != 0) return fail(s, L"Couldn't prepare the Inspect folder", r);
    if (GetFileAttributesW(keys) == INVALID_FILE_ATTRIBUTES) {
        net_folder_default(L"inspect\\data\\wg.conf", shared, MAX_PATH);
        if (s->setup_files_only || GetFileAttributesW(shared) == INVALID_FILE_ATTRIBUTES) s->setup_files_only = TRUE;
        else if (!migrate_shared_keys(s)) return FALSE;
    }
    return reuse_or_choose_port(s);
}

static BOOL make_capture(Session *s, const wchar_t *me)
{
    wchar_t dir[MAX_PATH], sddl[400]; SYSTEMTIME t; SECURITY_ATTRIBUTES sa = { sizeof(sa) }; HANDLE file; DWORD r;
    GetLocalTime(&t); net_folder_file(L"captures", dir, MAX_PATH);
    /* mitmproxy checks that this folder exists, so let everyone see that, but not what's inside. */
    swprintf_s(sddl, 400, L"(A;OICI;FRFX;;;%s)(A;;0x100080;;;WD)", me);
    if ((r = net_folder_protect(dir, sddl)) != 0) return fail(s, L"Couldn't save the traffic", r);
    if (_snwprintf_s(s->capture, MAX_PATH, _TRUNCATE, L"%s\\%04d-%02d-%02d-%02d%02d%02d-vm-%016llx.flow", dir, t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, s->vm) < 0) return fail(s, L"The save folder's path is too long", 0);
    swprintf_s(sddl, 400, L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;%s)(A;;0x12019f;;;%s)", me, s->sid);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL)) return fail(s, L"Couldn't save the traffic", GetLastError());
    file = CreateFileW(s->capture, GENERIC_WRITE, 0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL); r = GetLastError();
    LocalFree(sa.lpSecurityDescriptor);
    if (file == INVALID_HANDLE_VALUE) { s->capture[0] = 0; return fail(s, L"Couldn't save the traffic", r); }
    CloseHandle(file);
    return TRUE;
}

static BOOL make_folders(Session *s)
{
    wchar_t path[MAX_PATH], aces[400], *me = net_folder_user(); DWORD r; BOOL ok;
    if (!me) return fail(s, L"Couldn't tell who's signed in", 0);
    if (s->save && !net_folder_ready()) { LocalFree(me); return fail(s, L"The save folder isn't available", 0); }
    swprintf_s(aces, 400, L"(A;OICI;FRFX;;;%s)", s->sid); r = net_folder_protect(s->dir, aces);
    if (!r) { swprintf_s(aces, 400, L"(A;;FRFX;;;%s)(A;OICI;0x1301bf;;;%s)", me, s->sid); r = net_folder_protect(s->data, aces); }
    swprintf_s(aces, 400, L"(A;OICI;FRFX;;;%s)(A;OICI;0x1301bf;;;%s)", me, s->sid);
    if (!r) { swprintf_s(path, MAX_PATH, L"%s\\vm-setup", s->data); r = net_folder_protect(path, aces); }
    ok = r ? fail(s, L"Couldn't prepare the Inspect folder", r) : !s->save || make_capture(s, me);
    LocalFree(me);
    return ok;
}

static void ip_range(FWPM_FILTER_CONDITION0 *c, FWP_RANGE0 *r, const GUID *field, UINT32 lo, UINT32 hi)
{
    r->valueLow.type = r->valueHigh.type = FWP_UINT32; r->valueLow.uint32 = lo; r->valueHigh.uint32 = hi;
    c->fieldKey = *field; c->matchType = FWP_MATCH_RANGE; c->conditionValue.type = FWP_RANGE_TYPE; c->conditionValue.rangeValue = r;
}

static void flag(FWPM_FILTER_CONDITION0 *c, FWP_MATCH_TYPE match, UINT32 value)
{
    c->fieldKey = FWPM_CONDITION_FLAGS; c->matchType = match; c->conditionValue.type = FWP_UINT32; c->conditionValue.uint32 = value;
}

static UINT32 this_pc_address(const Session *s) { return (s->ip & 0xFFFFFF00) | 1; }

static void udp_port(FWPM_FILTER_CONDITION0 *c, const GUID *field, int port)
{
    c[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL; c[0].matchType = FWP_MATCH_EQUAL; c[0].conditionValue.type = FWP_UINT8; c[0].conditionValue.uint8 = IPPROTO_UDP;
    c[1].fieldKey = *field; c[1].matchType = FWP_MATCH_EQUAL; c[1].conditionValue.type = FWP_UINT16; c[1].conditionValue.uint16 = (UINT16)port;
}

static DWORD add(Session *s, const wchar_t *name, const GUID *layer, const GUID *sublayer, BOOL permit, FWPM_FILTER_CONDITION0 *c, int n, UINT64 *id)
{
    FWPM_FILTER0 f = {0};
    f.displayData.name = (wchar_t *)name; f.layerKey = *layer; f.subLayerKey = *sublayer;
    f.weight.type = FWP_UINT8; f.weight.uint8 = permit ? 4 : 1; f.action.type = permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
    f.numFilterConditions = n; f.filterCondition = c;
    return FwpmFilterAdd0(s->engine, &f, NULL, id);
}

static BOOL make_filters(Session *s)
{
    FWPM_FILTER_CONDITION0 c[MAX_RANGES + 1]; FWP_RANGE0 r[MAX_RANGES + 1];
    FWPM_SESSION0 session = {0}; FWPM_SUBLAYER0 sub = {0}; FWP_BYTE_BLOB who; FWPM_FILTER_CONDITION0 account = {0}; int n = 1; DWORD e; ULONG size = 65536;
    IP_ADAPTER_ADDRESSES *all = malloc(size);
    e = all ? GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, NULL, all, &size) : ERROR_OUTOFMEMORY;
    if (e) { free(all); return fail(s, L"Couldn't keep mitmproxy off this PC's network", e); }
    who.data = s->who; who.size = s->who_size;
    account.fieldKey = FWPM_CONDITION_ALE_USER_ID; account.matchType = FWP_MATCH_EQUAL; account.conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE; account.conditionValue.sd = &who;
    ZeroMemory(c, sizeof(c)); c[0] = account;
    for (int i = 0; i < ARRAYSIZE(LOCAL); i++, n++) ip_range(&c[n], &r[n], &FWPM_CONDITION_IP_REMOTE_ADDRESS, LOCAL[i].lo, LOCAL[i].hi);
    for (IP_ADAPTER_ADDRESSES *a = all; a; a = a->Next) for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next) {
        UINT32 ip = ntohl(((SOCKADDR_IN *)u->Address.lpSockaddr)->sin_addr.s_addr);
        if (n > MAX_RANGES) { free(all); return fail(s, L"Couldn't keep mitmproxy off this PC's network: too many addresses", 0); }
        ip_range(&c[n], &r[n], &FWPM_CONDITION_IP_REMOTE_ADDRESS, ip, ip); n++;
    }
    free(all);
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    e = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &s->engine);
    if (e) { s->engine = NULL; return fail(s, L"Couldn't keep mitmproxy off this PC's network", e); }
    if (UuidCreate(&s->sublayer) != RPC_S_OK) return fail(s, L"Couldn't start mitmproxy", 0);
    sub.subLayerKey = s->sublayer; sub.displayData.name = L"App Sandbox inspection"; sub.weight = 0xFFF1;
    e = FwpmSubLayerAdd0(s->engine, &sub, NULL);
    if (!e) e = add(s, L"App Sandbox inspect: no local connections", &FWPM_LAYER_ALE_AUTH_CONNECT_V4, &s->sublayer, FALSE, c, n, NULL);
    ZeroMemory(c, sizeof(c)); c[0] = account;
    if (!e) e = add(s, L"App Sandbox inspect: no IPv6", &FWPM_LAYER_ALE_AUTH_CONNECT_V6, &s->sublayer, FALSE, c, 1, NULL);
    flag(&c[1], FWP_MATCH_FLAGS_NONE_SET, FWP_CONDITION_FLAG_IS_LOOPBACK);
    if (!e) e = add(s, L"App Sandbox inspect: closed", &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, &s->sublayer, FALSE, c, 2, NULL);
    if (!e) e = add(s, L"App Sandbox inspect: closed (IPv6)", &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, &s->sublayer, FALSE, c, 2, NULL);
    ZeroMemory(c, sizeof(c)); c[0] = account; udp_port(&c[1], &FWPM_CONDITION_IP_LOCAL_PORT, s->port); ip_range(&c[3], &r[3], &FWPM_CONDITION_IP_REMOTE_ADDRESS, s->ip, s->ip);
    if (!e) e = add(s, L"App Sandbox inspect: tunnel out", &FWPM_LAYER_ALE_AUTH_CONNECT_V4, &s->sublayer, TRUE, c, 4, NULL);
    if (!e) e = add(s, L"App Sandbox inspect: tunnel in", &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, &s->sublayer, TRUE, c, 4, NULL);
    if (!e) e = add(s, L"App Sandbox inspect: tunnel through the PC shield", &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, &SHIELD_SUBLAYER, TRUE, c, 4, NULL);
    if (!e) e = add(s, L"App Sandbox inspect: tunnel to the VM through the PC shield", &FWPM_LAYER_ALE_AUTH_CONNECT_V4, &SHIELD_SUBLAYER, TRUE, c, 4, NULL);
    ZeroMemory(c, sizeof(c)); c[0] = account; udp_port(&c[1], &FWPM_CONDITION_IP_REMOTE_PORT, 53); ip_range(&c[3], &r[3], &FWPM_CONDITION_IP_REMOTE_ADDRESS, this_pc_address(s), this_pc_address(s));
    if (!e) e = add(s, L"App Sandbox inspect: name lookups", &FWPM_LAYER_ALE_AUTH_CONNECT_V4, &s->sublayer, TRUE, c, 4, NULL);
    /* Python connects to itself at startup. */
    ZeroMemory(c, sizeof(c)); c[0] = account; ip_range(&c[1], &r[1], &FWPM_CONDITION_IP_REMOTE_ADDRESS, IP4(127,0,0,1), IP4(127,0,0,1));
    if (!e) e = add(s, L"App Sandbox inspect: starting", &FWPM_LAYER_ALE_AUTH_CONNECT_V4, &s->sublayer, TRUE, c, 2, &s->starting_filter);
    flag(&c[2], FWP_MATCH_FLAGS_ALL_SET, FWP_CONDITION_FLAG_IS_REAUTHORIZE);
    if (!e) e = add(s, L"App Sandbox inspect: connections made while starting", &FWPM_LAYER_ALE_AUTH_CONNECT_V4, &s->sublayer, TRUE, c, 3, NULL);
    return e ? fail(s, L"Couldn't keep mitmproxy off this PC's network", e) : TRUE;
}

static int free_port(void)
{
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP); SOCKADDR_IN a = {0}; int len = sizeof(a), port = 0;
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (!bind(c, (SOCKADDR *)&a, sizeof(a)) && !getsockname(c, (SOCKADDR *)&a, &len)) port = ntohs(a.sin_port);
    closesocket(c);
    return port;
}

static BOOL launch(Session *s)
{
    wchar_t exe[MAX_PATH], script[MAX_PATH], address[16], id[40], sddl[200], cmd[2048], save[MAX_PATH * 2 + 80] = L""; SECURITY_ATTRIBUTES sa = { sizeof(sa) }; FILE *f = NULL;
    const IN_ADDR pc = { .s_addr = htonl(this_pc_address(s)) }; wchar_t host[32]; STARTUPINFOW si = { sizeof(si) }; PROCESS_INFORMATION pi; int n;
    ExpandEnvironmentStringsW(L"%ProgramW6432%\\mitmproxy\\bin\\mitmweb.exe", exe, MAX_PATH);
    if (GetFileAttributesW(exe) == INVALID_FILE_ATTRIBUTES) return fail(s, L"Install mitmproxy on this PC first, from mitmproxy.org", 0);
    if (!random_text(id, 32)) return fail(s, L"Couldn't start mitmproxy", 0);
    swprintf_s(s->pipe_name, ARRAYSIZE(s->pipe_name), L"\\\\.\\pipe\\AppSandboxInspect-%s", id);
    swprintf_s(sddl, 200, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;%s)", s->sid);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL)) return fail(s, L"Couldn't start mitmproxy", GetLastError());
    s->pipe = CreateNamedPipeW(s->pipe_name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS, 1, 8192, 8192, 0, &sa);
    LocalFree(sa.lpSecurityDescriptor);
    if (s->pipe == INVALID_HANDLE_VALUE) { s->pipe = NULL; return fail(s, L"Couldn't start mitmproxy", GetLastError()); }
    InetNtopW(AF_INET, &pc, address, ARRAYSIZE(address)); swprintf_s(host, 32, L"%s:%d", address, s->port);
    swprintf_s(script, MAX_PATH, L"%s\\guard.py", s->dir);
    if (_wfopen_s(&f, script, L"wt, ccs=UTF-8") || !f) return fail(s, L"Couldn't start mitmproxy", 0);
    n = fwprintf(f, SCRIPT, s->pipe_name, s->page_pass, s->data, host);
    if (fclose(f) || n < 0) return fail(s, L"Couldn't start mitmproxy", 0);
    if (!(s->page_port = free_port())) return fail(s, L"Couldn't start mitmproxy: no free port", 0);
    if (s->save) {
        wchar_t safe[MAX_PATH * 2], *to = safe;
        for (const wchar_t *p = s->capture; *p; p++) { if (*p == L'%') *to++ = L'%'; *to++ = *p; } /* mitmproxy treats % as a date code */
        *to = 0;
        swprintf_s(save, ARRAYSIZE(save), L" --set \"save_stream_file=%s\"", safe);
    }
    n = _snwprintf_s(cmd, ARRAYSIZE(cmd), _TRUNCATE, L"\"%s\" --mode wireguard:%s\\wg.conf@%d --set confdir=%s --set dns_name_servers=%s --set dns_use_hosts_file=false"
        L" --set web_host=127.0.0.1 --set web_port=%d --set web_open_browser=false --set connection_strategy=lazy --set stream_large_bodies=1m%s -s %s",
        exe, s->data, s->port, s->data, address, s->page_port, save, script);
    if (n < 0) return fail(s, L"Couldn't start mitmproxy: the save folder's path is too long", 0);
    si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    if (!CreateProcessWithLogonW(s->account_name, L".", s->account_pass, 0, exe, cmd, CREATE_NO_WINDOW, NULL, s->data, &si, &pi)) return fail(s, L"Couldn't start mitmproxy", GetLastError());
    CloseHandle(pi.hThread); s->process = pi.hProcess;
    return TRUE;
}

static BOOL finish_io(Session *s, OVERLAPPED *o, BOOL started, DWORD timeout, DWORD *done)
{
    HANDLE h[3] = { s->io, s->run->stop, s->process }; DWORD e = GetLastError();
    if (!started && e != ERROR_IO_PENDING && e != ERROR_PIPE_CONNECTED) return FALSE;
    if (!started && e == ERROR_PIPE_CONNECTED) return TRUE;
    if (WaitForMultipleObjects(3, h, FALSE, timeout) == WAIT_OBJECT_0) return GetOverlappedResult(s->pipe, o, done, FALSE);
    CancelIoEx(s->pipe, o); GetOverlappedResult(s->pipe, o, done, TRUE);
    return FALSE;
}

static BOOL turn_on(Session *s)
{
    char reply[64]; DWORD e = FwpmFilterDeleteById0(s->engine, s->starting_filter);
    if (e) return fail(s, L"Couldn't keep mitmproxy off this PC's network", e);
    if (s->setup_files_only) {
        swprintf_s(s->setup, ARRAYSIZE(s->setup), L"%s\\vm-setup", s->data);
        return FALSE;
    }
    s->tunnel = TRUE;
    if (!netgate_set_inspect(s->vm, s->port)) return fail(s, L"Couldn't open the VM firewall for Inspect", 0);
    if (!helper(s->ip, "INSPECT ON\n", reply, sizeof(reply)) || strcmp(reply, "running")) return fail(s, L"The tunnel in the VM didn't start", 0);
    ui_log(L"Network: Inspect is on.");
    set_state(INSPECT_ON, s);
    return TRUE;
}

static const char *answer(Session *s, char *line)
{
    char proto[4], ip[16], site[256], list[640]; wchar_t host[256]; int port, vm_port; IN_ADDR a;
    if (!strcmp(line, "PING")) return "OK\n";
    if (!strcmp(line, "READY")) return s->run->status.state == INSPECT_STARTING && turn_on(s) ? "OK\n" : NULL;
    if (sscanf_s(line, "ASK %3s %15s %d %d %255s", proto, 4, ip, 16, &port, &vm_port, site, 256) == 5 && inet_pton(AF_INET, ip, &a) == 1 && port > 0 && port < 65536) {
        int r;
        swprintf_s(host, 256, L"%S", site);
        r = netgate_ask(s->vm, ntohl(a.s_addr), port, vm_port, !strcmp(proto, "udp"), strcmp(site, "-") ? host : NULL);
        return r == NETGATE_ALLOW_ALL ? "ALLOW\n" : r == NETGATE_ASK ? "WAIT\n" : "BLOCK\n";
    }
    if (sscanf_s(line, "NAME %253s %639s", site, 256, list, 640) == 2) {
        UINT32 ips[32]; int n = 0; char *next = NULL;
        for (char *p = strtok_s(list, ",", &next); p && n < 32; p = strtok_s(NULL, ",", &next)) if (inet_pton(AF_INET, p, &a) == 1) ips[n++] = ntohl(a.s_addr);
        netgate_learn_name(s->vm, site, ips, n);
        return "OK\n";
    }
    if (!strncmp(line, "FAIL ", 5)) { swprintf_s(s->problem, ARRAYSIZE(s->problem), L"mitmproxy failed: %.200S", line + 5); return NULL; }
    return "OK\n";
}

#define MITMPROXY_HANG_MS 40000

static void serve(Session *s)
{
    char b[4096]; DWORD have = 0, got = 0; OVERLAPPED o = {0};
    s->io = o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!o.hEvent) return;
    if (!finish_io(s, &o, ConnectNamedPipe(s->pipe, &o), MITMPROXY_HANG_MS, &got)) { if (WaitForSingleObject(s->run->stop, 0)) fail(s, L"mitmproxy didn't start", 0); return; }
    for (;;) {
        char *end; const char *reply; DWORD n;
        ResetEvent(o.hEvent); got = 0;
        if (!finish_io(s, &o, ReadFile(s->pipe, b + have, sizeof(b) - 1 - have, NULL, &o), MITMPROXY_HANG_MS, &got) || !got) break;
        have += got; b[have] = 0;
        while ((end = strchr(b, '\n')) != NULL) {
            *end = 0;
            reply = answer(s, b);
            if (!reply) return;
            have -= (DWORD)(end + 1 - b); memmove(b, end + 1, have + 1);
            ResetEvent(o.hEvent);
            if (!finish_io(s, &o, WriteFile(s->pipe, reply, (DWORD)strlen(reply), NULL, &o), 5000, &n)) goto ended;
        }
        if (have == sizeof(b) - 1) break;
    }
ended:
    if (WaitForSingleObject(s->run->stop, 0)) fail(s, s->run->status.state == INSPECT_ON ? L"mitmproxy stopped unexpectedly" : L"mitmproxy didn't start. Its port may be in use", 0);
}

static DWORD WINAPI session_thread(void *context)
{
    Session *s = context; char reply[64] = ""; UINT32 ip;
    if (!netgate_vm_ip(s->vm, &s->ip)) fail(s, L"Start the VM first, on a NAT network", 0);
    else if (!helper(s->ip, "INSPECT ?\n", reply, sizeof(reply)) || (strcmp(reply, "stopped") && strcmp(reply, "running"))) {
        s->setup_files_only = TRUE;
    }
    if (!s->problem[0] && find_setup(s) && make_account(s) && make_folders(s) && make_filters(s) && launch(s)) serve(s);
    set_state(INSPECT_STOPPING, s);
    if (s->tunnel && (!helper(s->ip, "INSPECT OFF\n", reply, sizeof(reply)) || strcmp(reply, "stopped")) && netgate_vm_ip(s->vm, &ip) && !s->problem[0])
        fail(s, L"The tunnel in the VM didn't turn off. Restart the VM", 0);
    if (s->process) { TerminateProcess(s->process, 0); WaitForSingleObject(s->process, 5000); CloseHandle(s->process); }
    if (s->tunnel) netgate_set_inspect(s->vm, 0);
    if (s->pipe) CloseHandle(s->pipe);
    if (s->io) CloseHandle(s->io);
    if (s->account) delete_account(s->account_name);
    if (s->capture[0] && !s->tunnel) DeleteFileW(s->capture);
    if (s->engine) FwpmEngineClose0(s->engine);
    if (s->who) LocalFree(s->who);
    if (s->problem[0]) ui_log(L"Network: Inspect stopped. %s.", s->problem);
    else if (s->setup[0]) ui_log(L"Network: Inspect setup files are in %s.", s->setup);
    else ui_log(L"Network: Inspect stopped.");
    set_state(INSPECT_OFF, s);
    SecureZeroMemory(s, sizeof(*s)); free(s);
    return 0;
}

static Run *find_run_locked(UINT64 vm)
{
    for (int i = 0; i < MAX_RUNS; i++) if (vm && g_runs[i].vm == vm) return &g_runs[i];
    return NULL;
}

static Run *free_run_locked(void)
{
    for (int i = 0; i < MAX_RUNS; i++) if (!g_runs[i].vm) return &g_runs[i];
    for (int i = 0; i < MAX_RUNS; i++) if (g_runs[i].status.state == INSPECT_OFF) return &g_runs[i];
    return NULL;
}

void inspect_init(void)
{
    wchar_t name[21];
    delete_account(ACCOUNT);
    for (int i = 0; i < MAX_RUNS; i++) { swprintf_s(name, ARRAYSIZE(name), ACCOUNT L"%d", i); delete_account(name); }
    g_ready = TRUE;
}

ASB_API void inspect_start(UINT64 vm, BOOL save)
{
    Session *s; Run *r;
    AcquireSRWLockExclusive(&g_lock);
    r = find_run_locked(vm);
    if (!r) r = free_run_locked();
    if (g_ready && vm && r && r->status.state == INSPECT_OFF && (s = calloc(1, sizeof(*s))) != NULL) {
        if (r->thread) CloseHandle(r->thread);
        if (!r->stop) r->stop = CreateEventW(NULL, TRUE, FALSE, NULL); else ResetEvent(r->stop);
        ZeroMemory(&r->status, sizeof(r->status));
        r->vm = s->vm = vm; s->run = r; s->save = save; r->status.state = INSPECT_STARTING;
        r->thread = r->stop ? CreateThread(NULL, 0, session_thread, s, 0, NULL) : NULL;
        if (!r->thread) { r->status.state = INSPECT_OFF; free(s); }
    }
    ReleaseSRWLockExclusive(&g_lock);
    netgate_notify();
}

ASB_API void inspect_stop(UINT64 vm)
{
    Run *r;
    AcquireSRWLockShared(&g_lock);
    r = find_run_locked(vm);
    if (r && r->stop) SetEvent(r->stop);
    ReleaseSRWLockShared(&g_lock);
}

ASB_API void inspect_get_status(UINT64 vm, InspectStatus *status)
{
    const Run *r;
    AcquireSRWLockShared(&g_lock);
    r = find_run_locked(vm);
    if (r) *status = r->status; else ZeroMemory(status, sizeof(*status));
    ReleaseSRWLockShared(&g_lock);
}

ASB_API BOOL inspect_any_running(void)
{
    BOOL any = FALSE;
    AcquireSRWLockShared(&g_lock);
    for (int i = 0; i < MAX_RUNS; i++) any |= g_runs[i].status.state != INSPECT_OFF;
    ReleaseSRWLockShared(&g_lock);
    return any;
}

static int captures_in(const wchar_t *dir, BOOL delete_them)
{
    wchar_t path[MAX_PATH]; WIN32_FIND_DATAW file; HANDLE find; int left = 0; DWORD kind = GetFileAttributesW(dir);
    if (kind == INVALID_FILE_ATTRIBUTES || kind & FILE_ATTRIBUTE_REPARSE_POINT || _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\*.flow", dir) < 0) return 0;
    find = FindFirstFileW(path, &file);
    if (find == INVALID_HANDLE_VALUE) return 0;
    do {
        if (file.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (!delete_them || _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\%s", dir, file.cFileName) < 0 || !DeleteFileW(path)) left++;
    } while (FindNextFileW(find, &file));
    FindClose(find);
    return left;
}

ASB_API int inspect_captures(BOOL delete_them)
{
    wchar_t current[MAX_PATH], normal[MAX_PATH], old[MAX_PATH];
    net_folder_file(L"captures", current, MAX_PATH);
    net_folder_default(L"captures", normal, MAX_PATH);
    net_folder_default(L"inspect\\data\\captures", old, MAX_PATH);
    return captures_in(current, delete_them) + (_wcsicmp(current, normal) ? captures_in(normal, delete_them) : 0) + captures_in(old, delete_them);
}

void inspect_vm_stopped(UINT64 vm) { inspect_stop(vm); }

static void delete_folder_without_following_links(const wchar_t *dir)
{
    wchar_t path[MAX_PATH]; WIN32_FIND_DATAW d; HANDLE find;
    if (_snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\*", dir) < 0) return;
    find = FindFirstFileW(path, &d);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(d.cFileName, L".") || !wcscmp(d.cFileName, L"..") || _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\%s", dir, d.cFileName) < 0) continue;
            if (!(d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) DeleteFileW(path);
            else if (d.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) RemoveDirectoryW(path);
            else delete_folder_without_following_links(path);
        } while (FindNextFileW(find, &d));
        FindClose(find);
    }
    RemoveDirectoryW(dir);
}

void inspect_vm_deleted(UINT64 vm)
{
    wchar_t name[40], dir[MAX_PATH]; InspectStatus s; DWORD kind;
    inspect_get_status(vm, &s);
    if (!vm || s.state != INSPECT_OFF) return;
    swprintf_s(name, 40, VM_FOLDER, vm); net_folder_default(name, dir, MAX_PATH);
    kind = GetFileAttributesW(dir);
    if (kind != INVALID_FILE_ATTRIBUTES && !(kind & FILE_ATTRIBUTE_REPARSE_POINT)) delete_folder_without_following_links(dir);
}

void inspect_shutdown(void)
{
    const ULONGLONG until = GetTickCount64() + 40000;
    AcquireSRWLockExclusive(&g_lock);
    g_ready = FALSE;
    for (int i = 0; i < MAX_RUNS; i++) if (g_runs[i].stop) SetEvent(g_runs[i].stop);
    ReleaseSRWLockExclusive(&g_lock);
    for (int i = 0; i < MAX_RUNS; i++) {
        const ULONGLONG now = GetTickCount64();
        if (!g_runs[i].thread) continue;
        WaitForSingleObject(g_runs[i].thread, now < until ? (DWORD)(until - now) : 0);
        CloseHandle(g_runs[i].thread); g_runs[i].thread = NULL;
    }
}
