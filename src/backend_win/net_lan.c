#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <iphlpapi.h>
#pragma warning(push)
#pragma warning(disable: 4201)
#include <netfw.h>
#include <netlistmgr.h>
#pragma warning(pop)
#include <stdio.h>
#include <stdlib.h>
#include "netgate.h"
#include "net_lan.h"
#include "net_shared.h"
#include "ui.h"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")

#define LAN_RULE L"App Sandbox: ports of VMs opened to your network"
#define LAN_RETRY_MS 5000
#define MAX_LINKS 256
#define MAX_LINKS_PER_PORT 64
#define LINK_STACK (128 * 1024)
#define MAX_PEERS 64
#define PEER_IDLE_MS 120000
#define PEER_CHECK_MS 5000
#define PACKET_SIZE 65536
#define MAX_NETS 64
#define MAX_SEEN 64

typedef struct { SOCKADDR_IN device; SOCKET vm; ULONGLONG used; } Peer;
typedef struct { LanForward f; SOCKET listener; WSAEVENT arrived; HANDLE stop, thread; Peer *peers; int peer_count; char *packet; } Port;
typedef struct { UINT32 own; int prefix; NET_IFINDEX index; BOOL vpn, trusted; } Net;
typedef struct Link { struct Link *next; const Port *port; LanForward f; SOCKET device, vm; UINT32 ip; LONG copying; BOOL cut; } Link;

static SRWLOCK g_lan_lock = SRWLOCK_INIT;
static Link *g_links;
static struct { UINT64 vm; int vm_port, pc_port, state; BOOL udp; } g_lan_states[NETGATE_MAX_RULES]; static int g_lan_state_count;
static Port *g_ports[NETGATE_MAX_RULES]; static int g_port_count;
static Net g_nets[MAX_NETS]; static int g_net_count;
static NetGateSeen g_seen[MAX_SEEN]; static int g_seen_count; static ULONGLONG g_seen_told; static BOOL g_seen_later;

static INetFwPolicy2 *open_fw_policy(void)
{
    INetFwPolicy2 *policy = NULL;
    return SUCCEEDED(CoCreateInstance(&CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2, (void **)&policy)) ? policy : NULL;
}

static void remove_fw_rules(INetFwRules *rules, BSTR name)
{
    INetFwRule *rule;
    for (int i = 0; i < 16 && SUCCEEDED(INetFwRules_Item(rules, name, &rule)); i++) {
        INetFwRule_Release(rule);
        if (FAILED(INetFwRules_Remove(rules, name))) return;
    }
}

static void add_device_nets(wchar_t *list, size_t cap)
{
    for (int i = 0; i < ARRAYSIZE(DEVICE_NETS); i++) {
        const IN_ADDR lo = { .s_addr = htonl(DEVICE_NETS[i].lo) }, hi = { .s_addr = htonl(DEVICE_NETS[i].hi) }; wchar_t from[16], to[16], one[40];
        InetNtopW(AF_INET, &lo, from, ARRAYSIZE(from)); InetNtopW(AF_INET, &hi, to, ARRAYSIZE(to));
        swprintf_s(one, ARRAYSIZE(one), L",%s-%s", from, to); wcscat_s(list, cap, one);
    }
}

static HRESULT add_fw_rule(INetFwRules *rules, BSTR name, BOOL udp, const wchar_t *ports, const wchar_t *vpn_addresses)
{
    wchar_t exe[MAX_PATH]; const DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH); HRESULT hr = E_FAIL; INetFwRule *rule = NULL;
    wchar_t devices[256] = L"LocalSubnet"; if (vpn_addresses) add_device_nets(devices, ARRAYSIZE(devices));
    BSTR about = SysAllocString(L"Lets your network or VPN reach the VM ports you opened."),
        program = SysAllocString(exe), list = SysAllocString(ports), own = SysAllocString(vpn_addresses ? vpn_addresses : L"*"),
        from = SysAllocString(devices);
    if (n && n < MAX_PATH && about && program && list && own && from) hr = CoCreateInstance(&CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwRule, (void **)&rule);
    if (SUCCEEDED(hr)) hr = INetFwRule_put_Name(rule, name);
    if (SUCCEEDED(hr)) hr = INetFwRule_put_Description(rule, about);
    if (SUCCEEDED(hr)) hr = INetFwRule_put_ApplicationName(rule, program);
    if (SUCCEEDED(hr)) hr = INetFwRule_put_Protocol(rule, udp ? NET_FW_IP_PROTOCOL_UDP : NET_FW_IP_PROTOCOL_TCP);
    if (SUCCEEDED(hr)) hr = INetFwRule_put_LocalPorts(rule, list);
    if (SUCCEEDED(hr)) hr = INetFwRule_put_LocalAddresses(rule, own);
    if (SUCCEEDED(hr)) hr = INetFwRule_put_RemoteAddresses(rule, from);
    if (SUCCEEDED(hr)) hr = INetFwRule_put_Direction(rule, NET_FW_RULE_DIR_IN);
    if (SUCCEEDED(hr)) hr = INetFwRule_put_Profiles(rule, vpn_addresses ? NET_FW_PROFILE2_ALL : NET_FW_PROFILE2_PRIVATE | NET_FW_PROFILE2_DOMAIN);
    if (SUCCEEDED(hr)) hr = INetFwRule_put_Action(rule, NET_FW_ACTION_ALLOW);
    if (SUCCEEDED(hr)) hr = INetFwRule_put_Enabled(rule, VARIANT_TRUE);
    if (SUCCEEDED(hr)) hr = INetFwRules_Add(rules, rule);
    if (rule) INetFwRule_Release(rule);
    SysFreeString(about); SysFreeString(program); SysFreeString(list); SysFreeString(own); SysFreeString(from);
    return hr;
}

static BOOL replace_fw_rules(const wchar_t *tcp, const wchar_t *udp, const wchar_t *vpn)
{
    HRESULT hr = E_FAIL; INetFwPolicy2 *policy = open_fw_policy(); INetFwRules *rules = NULL; BSTR name = SysAllocString(LAN_RULE);
    if (policy && name) hr = INetFwPolicy2_get_Rules(policy, &rules);
    if (SUCCEEDED(hr)) remove_fw_rules(rules, name);
    for (int i = 0; i < 2; i++) {
        const wchar_t *ports = i ? udp : tcp;
        if (SUCCEEDED(hr) && ports[0]) hr = add_fw_rule(rules, name, i, ports, NULL);
        if (SUCCEEDED(hr) && ports[0] && vpn[0]) hr = add_fw_rule(rules, name, i, ports, vpn);
    }
    if (FAILED(hr) && rules) remove_fw_rules(rules, name);
    if (rules) INetFwRules_Release(rules);
    if (policy) INetFwPolicy2_Release(policy);
    SysFreeString(name);
    return SUCCEEDED(hr);
}

static BOOL in_subnet(UINT32 ip, UINT32 own, int prefix)
{
    return prefix >= 1 && prefix <= 32 && !((ip ^ own) & (0xFFFFFFFFu << (32 - prefix)));
}

static BOOL is_device_address(UINT32 ip)
{
    BOOL found = FALSE;
    for (int i = 0; i < ARRAYSIZE(DEVICE_NETS); i++) found |= ip >= DEVICE_NETS[i].lo && ip <= DEVICE_NETS[i].hi;
    return found;
}

static BOOL is_vpn(const IP_ADAPTER_ADDRESSES *a) { return a->IfType == IF_TYPE_PROP_VIRTUAL || a->IfType == IF_TYPE_TUNNEL || a->IfType == IF_TYPE_PPP; }

static IP_ADAPTER_ADDRESSES *get_adapters(void)
{
    const ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER; ULONG size = 32768; IP_ADAPTER_ADDRESSES *all = NULL;
    for (int i = 0; i < 3; i++) {
        ULONG e;
        free(all); all = malloc(size);
        if (!all) return NULL;
        e = GetAdaptersAddresses(AF_INET, flags, NULL, all, &size);
        if (!e) return all;
        if (e != ERROR_BUFFER_OVERFLOW) break;
    }
    free(all);
    return NULL;
}

static int non_public_adapters(GUID *out, int cap)
{
    INetworkListManager *list = NULL; IEnumNetworkConnections *all = NULL; INetworkConnection *one; ULONG got; int n = 0;
    if (FAILED(CoCreateInstance(&CLSID_NetworkListManager, NULL, CLSCTX_ALL, &IID_INetworkListManager, (void **)&list))) return 0;
    if (SUCCEEDED(INetworkListManager_GetNetworkConnections(list, &all)) && all) {
        while (n < cap && IEnumNetworkConnections_Next(all, 1, &one, &got) == S_OK && got) {
            INetwork *network = NULL; NLM_NETWORK_CATEGORY kind = NLM_NETWORK_CATEGORY_PUBLIC;
            if (SUCCEEDED(INetworkConnection_GetNetwork(one, &network)) && network) {
                if (SUCCEEDED(INetwork_GetCategory(network, &kind)) && kind != NLM_NETWORK_CATEGORY_PUBLIC && SUCCEEDED(INetworkConnection_GetAdapterId(one, &out[n]))) n++;
                INetwork_Release(network);
            }
            INetworkConnection_Release(one);
        }
        IEnumNetworkConnections_Release(all);
    }
    INetworkListManager_Release(list);
    return n;
}

static int read_nets(Net *out, int cap)
{
    GUID trusted[32]; const int trusted_count = non_public_adapters(trusted, ARRAYSIZE(trusted)); IP_ADAPTER_ADDRESSES *all = get_adapters(); int n = 0;
    for (const IP_ADAPTER_ADDRESSES *a = all; a; a = a->Next) {
        GUID id; BOOL is_trusted = FALSE;
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || ConvertInterfaceLuidToGuid(&a->Luid, &id)) continue;
        for (int i = 0; i < trusted_count; i++) is_trusted |= IsEqualGUID(&trusted[i], &id);
        for (const IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u && n < cap; u = u->Next) {
            const UINT32 own = ntohl(((const SOCKADDR_IN *)u->Address.lpSockaddr)->sin_addr.s_addr);
            if (netgate_is_vm_network(own) || in_subnet(own, IP4(169,254,0,0), 16)) continue;
            ZeroMemory(&out[n], sizeof(*out));
            out[n].own = own; out[n].prefix = u->OnLinkPrefixLength; out[n].index = a->IfIndex; out[n].vpn = is_vpn(a); out[n++].trusted = is_trusted;
        }
    }
    free(all);
    return n;
}

static BOOL is_reached_through_vpn(UINT32 ip)
{
    BOOL found = FALSE; MIB_IPFORWARD_ROW2 route; SOCKADDR_INET to = {0}, from;
    to.Ipv4.sin_family = AF_INET; to.Ipv4.sin_addr.s_addr = htonl(ip);
    if (GetBestRoute2(NULL, 0, NULL, &to, 0, &route, &from)) return FALSE;
    AcquireSRWLockShared(&g_lan_lock);
    for (int i = 0; i < g_net_count; i++) found |= g_nets[i].vpn && g_nets[i].index == route.InterfaceIndex;
    ReleaseSRWLockShared(&g_lan_lock);
    return found;
}

static BOOL is_neighbor(UINT32 ip)
{
    BOOL on_our_subnet = FALSE;
    if (netgate_is_vm_network(ip) || ip >> 24 == 127) return FALSE;
    AcquireSRWLockShared(&g_lan_lock);
    for (int i = 0; i < g_net_count; i++) on_our_subnet |= (g_nets[i].trusted || g_nets[i].vpn) && in_subnet(ip, g_nets[i].own, g_nets[i].prefix);
    ReleaseSRWLockShared(&g_lan_lock);
    return on_our_subnet || (is_device_address(ip) && is_reached_through_vpn(ip));
}

BOOL net_lan_address(BOOL vpn, wchar_t out[16])
{
    ULONG best = ULONG_MAX; IP_ADAPTER_ADDRESSES *all = get_adapters();
    out[0] = 0;
    for (const IP_ADAPTER_ADDRESSES *a = all; a; a = a->Next) {
        const BOOL right = vpn ? is_vpn(a) : (a->IfType == IF_TYPE_ETHERNET_CSMACD || a->IfType == IF_TYPE_IEEE80211) && a->FirstGatewayAddress;
        if (!right || a->OperStatus != IfOperStatusUp || !a->FirstUnicastAddress || a->Ipv4Metric >= best) continue;
        if (InetNtopW(AF_INET, &((SOCKADDR_IN *)a->FirstUnicastAddress->Address.lpSockaddr)->sin_addr, out, 16)) best = a->Ipv4Metric;
    }
    free(all);
    return out[0] != 0;
}

static void CALLBACK tell_later(PTP_CALLBACK_INSTANCE instance, void *unused)
{
    (void)instance; (void)unused;
    Sleep(1000);
    AcquireSRWLockExclusive(&g_lan_lock); g_seen_later = FALSE; g_seen_told = GetTickCount64(); ReleaseSRWLockExclusive(&g_lan_lock);
    net_lan_news();
}

static void saw_device(const LanForward *f, UINT32 ip, BOOL refused)
{
    NetGateSeen now = {0}; SYSTEMTIME t; int at = 0; BOOL news, tell, later; const ULONGLONG tick = GetTickCount64(); IN_ADDR a;
    if (ip >> 24 == 127) return;
    a.s_addr = htonl(ip); InetNtopW(AF_INET, &a, now.address, ARRAYSIZE(now.address)); GetLocalTime(&t);
    swprintf_s(now.time, ARRAYSIZE(now.time), L"%02d:%02d", t.wHour, t.wMinute);
    now.vm = f->vm; now.port = f->vm_port; now.udp = f->udp; now.refused = refused;
    AcquireSRWLockExclusive(&g_lan_lock);
    while (at < g_seen_count && (g_seen[at].vm != now.vm || g_seen[at].port != now.port || g_seen[at].udp != now.udp || wcscmp(g_seen[at].address, now.address))) at++;
    news = at == g_seen_count || g_seen[at].refused != refused || wcscmp(g_seen[at].time, now.time);
    if (at == g_seen_count) { if (g_seen_count < MAX_SEEN) g_seen_count++; else at--; }
    memmove(&g_seen[1], &g_seen[0], at * sizeof(*g_seen));
    g_seen[0] = now;
    tell = news && !g_seen_later && tick - g_seen_told >= 1000;
    later = news && !tell && !g_seen_later;
    if (tell) g_seen_told = tick;
    if (later) g_seen_later = TrySubmitThreadpoolCallback(tell_later, NULL, NULL);
    ReleaseSRWLockExclusive(&g_lan_lock);
    if (tell) net_lan_news();
}

int net_lan_seen(NetGateSeen *out, int cap)
{
    int n;
    AcquireSRWLockShared(&g_lan_lock);
    n = min(cap, g_seen_count); memcpy(out, g_seen, n * sizeof(*out));
    ReleaseSRWLockShared(&g_lan_lock);
    return n;
}

static BOOL is_allowed_by_rule(const LanForward *f, UINT32 ip)
{
    BOOL listed = !f->device_count;
    for (int i = 0; i < f->device_count; i++) listed |= f->devices[i] == ip;
    return listed;
}

static BOOL may_connect(const LanForward *f, UINT32 ip)
{
    const BOOL ok = is_allowed_by_rule(f, ip) && is_neighbor(ip);
    saw_device(f, ip, !ok);
    return ok;
}

static void cut_locked(Link *l)
{
    const SOCKET both[] = { l->device, l->vm };
    l->cut = TRUE;
    for (int i = 0; i < 2; i++) if (both[i] != INVALID_SOCKET) { shutdown(both[i], SD_BOTH); CancelIoEx((HANDLE)both[i], NULL); }
}

static void done_copying(Link *l)
{
    if (InterlockedDecrement(&l->copying)) return;
    AcquireSRWLockExclusive(&g_lan_lock);
    for (Link **at = &g_links; *at; at = &(*at)->next) if (*at == l) { *at = l->next; break; }
    ReleaseSRWLockExclusive(&g_lan_lock);
    closesocket(l->device);
    if (l->vm != INVALID_SOCKET) closesocket(l->vm);
    free(l);
}

static void copy_until_closed(Link *l, SOCKET from, SOCKET to)
{
    char data[16384]; int n;
    while ((n = recv(from, data, sizeof(data), 0)) > 0 && send(to, data, n, 0) == n);
    if (!n) shutdown(to, SD_SEND);
    else { AcquireSRWLockExclusive(&g_lan_lock); cut_locked(l); ReleaseSRWLockExclusive(&g_lan_lock); }
    done_copying(l);
}

static DWORD WINAPI copy_from_vm(void *context) { Link *l = context; copy_until_closed(l, l->vm, l->device); return 0; }

static void set_up_socket(SOCKET s)
{
    struct tcp_keepalive alive = { 1, 60000, 5000 }; BOOL on = TRUE; DWORD n;
    WSAIoctl(s, SIO_KEEPALIVE_VALS, &alive, sizeof(alive), NULL, 0, &n, NULL, NULL);
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&on, sizeof(on));
}

static SOCKADDR_IN ipv4_address(UINT32 ip, int port)
{
    SOCKADDR_IN a = {0};
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(ip); a.sin_port = htons((u_short)port);
    return a;
}

static SOCKADDR_IN vm_port_address(const LanForward *f) { return ipv4_address(f->vm_ip, f->vm_port); }

static BOOL bind_to_vm_gateway(SOCKET s, UINT32 vm_ip)
{
    const SOCKADDR_IN gateway = ipv4_address((vm_ip & 0xFFFFFF00) | 1, 0);
    return !bind(s, (const SOCKADDR *)&gateway, sizeof(gateway));
}

static SOCKET connect_to_vm(const Link *l)
{
    const SOCKADDR_IN vm = vm_port_address(&l->f); u_long nonblocking = 1; SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return s;
    if (bind_to_vm_gateway(s, l->f.vm_ip) && !ioctlsocket(s, FIONBIO, &nonblocking) && connect(s, (SOCKADDR *)&vm, sizeof(vm)) && WSAGetLastError() == WSAEWOULDBLOCK) {
        for (int i = 0; i < 20 && !l->cut; i++) {
            struct timeval wait = { 0, 250000 }; fd_set ok, failed; int r;
            FD_ZERO(&ok); FD_SET(s, &ok); failed = ok; r = select(0, NULL, &ok, &failed, &wait);
            if (r > 0 && FD_ISSET(s, &ok)) { nonblocking = 0; ioctlsocket(s, FIONBIO, &nonblocking); set_up_socket(s); return s; }
            if (r) break;
        }
    }
    closesocket(s);
    return INVALID_SOCKET;
}

static DWORD WINAPI serve_device(void *context)
{
    Link *l = context; const SOCKET vm = connect_to_vm(l); HANDLE back = NULL;
    AcquireSRWLockExclusive(&g_lan_lock);
    l->vm = vm;
    if (vm != INVALID_SOCKET && !l->cut) {
        InterlockedIncrement(&l->copying);
        back = CreateThread(NULL, LINK_STACK, copy_from_vm, l, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        if (!back) InterlockedDecrement(&l->copying);
    }
    ReleaseSRWLockExclusive(&g_lan_lock);
    if (!back) { done_copying(l); return 0; }
    CloseHandle(back);
    copy_until_closed(l, l->device, vm);
    return 0;
}

static int CALLBACK decide_before_accept(LPWSABUF from, LPWSABUF from_data, LPQOS qos, LPQOS group_qos, LPWSABUF to, LPWSABUF to_data, GROUP *group, DWORD_PTR context)
{
    (void)from_data; (void)qos; (void)group_qos; (void)to; (void)to_data; (void)group;
    if (!from || from->len < sizeof(SOCKADDR_IN)) return CF_REJECT;
    return may_connect(&((const Port *)context)->f, ntohl(((const SOCKADDR_IN *)from->buf)->sin_addr.s_addr)) ? CF_ACCEPT : CF_REJECT;
}

static void accept_device(const Port *p)
{
    int all = 0, here = 0, len = sizeof(SOCKADDR_IN); u_long blocking = 0; Link *l; HANDLE thread; SOCKADDR_IN from = {0};
    const SOCKET s = WSAAccept(p->listener, (SOCKADDR *)&from, &len, decide_before_accept, (DWORD_PTR)p);
    if (s == INVALID_SOCKET) return;
    WSAEventSelect(s, NULL, 0); ioctlsocket(s, FIONBIO, &blocking);
    l = calloc(1, sizeof(*l));
    if (!l) { closesocket(s); return; }
    set_up_socket(s);
    l->port = p; l->f = p->f; l->device = s; l->ip = ntohl(from.sin_addr.s_addr); l->vm = INVALID_SOCKET; l->copying = 1;
    AcquireSRWLockExclusive(&g_lan_lock);
    for (const Link *k = g_links; k; k = k->next) { all++; here += k->port == p; }
    if (all < MAX_LINKS && here < MAX_LINKS_PER_PORT) { l->next = g_links; g_links = l; l = NULL; }
    thread = l ? NULL : CreateThread(NULL, LINK_STACK, serve_device, g_links, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (!l && !thread) { l = g_links; g_links = l->next; }
    ReleaseSRWLockExclusive(&g_lan_lock);
    if (thread) CloseHandle(thread);
    else { closesocket(s); free(l); }
}

static DWORD WINAPI listen_thread(void *context)
{
    const Port *p = context; const HANDLE events[] = { p->stop, p->arrived }; WSANETWORKEVENTS seen;
    while (WaitForMultipleObjects(2, events, FALSE, INFINITE) == WAIT_OBJECT_0 + 1)
        if (WSAEnumNetworkEvents(p->listener, p->arrived, &seen) || !(seen.lNetworkEvents & FD_ACCEPT)) Sleep(10);
        else accept_device(p);
    return 0;
}

/* Otherwise a closed port on the other side breaks later reads. */
static void set_up_udp(SOCKET s)
{
    BOOL off = FALSE; DWORD n; int room = 1024 * 1024;
    WSAIoctl(s, SIO_UDP_CONNRESET, &off, sizeof(off), NULL, 0, &n, NULL, NULL);
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&room, sizeof(room));
}

static SOCKET udp_to_vm(const Port *p)
{
    const SOCKADDR_IN vm = vm_port_address(&p->f); SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return s;
    set_up_udp(s);
    if (bind_to_vm_gateway(s, p->f.vm_ip) && !connect(s, (SOCKADDR *)&vm, sizeof(vm)) && !WSAEventSelect(s, p->arrived, FD_READ)) return s;
    closesocket(s);
    return INVALID_SOCKET;
}

static Peer *find_peer(Port *p, const SOCKADDR_IN *device)
{
    Peer *q;
    for (int i = 0; i < p->peer_count; i++) if (p->peers[i].device.sin_addr.s_addr == device->sin_addr.s_addr && p->peers[i].device.sin_port == device->sin_port) return &p->peers[i];
    if (!may_connect(&p->f, ntohl(device->sin_addr.s_addr)) || p->peer_count == MAX_PEERS) return NULL;
    q = &p->peers[p->peer_count];
    q->device = *device; q->vm = udp_to_vm(p);
    if (q->vm == INVALID_SOCKET) return NULL;
    p->peer_count++;
    return q;
}

static BOOL pass_to_vm(Port *p, ULONGLONG now)
{
    for (int i = 0; i < 256; i++) {
        SOCKADDR_IN from; int len = sizeof(from); const int n = recvfrom(p->listener, p->packet, PACKET_SIZE, 0, (SOCKADDR *)&from, &len); Peer *q;
        if (n == SOCKET_ERROR) { if (WSAGetLastError() == WSAEWOULDBLOCK) return FALSE; continue; }
        q = find_peer(p, &from);
        if (q) { q->used = now; send(q->vm, p->packet, n, 0); }
    }
    return TRUE;
}

static BOOL pass_to_device(Port *p, Peer *q, ULONGLONG now)
{
    for (int i = 0; i < 64; i++) {
        const int n = recv(q->vm, p->packet, PACKET_SIZE, 0);
        if (n == SOCKET_ERROR) { if (WSAGetLastError() == WSAEWOULDBLOCK) return FALSE; continue; }
        q->used = now; sendto(p->listener, p->packet, n, 0, (const SOCKADDR *)&q->device, sizeof(q->device));
    }
    return TRUE;
}

static DWORD WINAPI udp_thread(void *context)
{
    Port *p = context; const HANDLE events[] = { p->stop, p->arrived }; ULONGLONG checked = GetTickCount64(); DWORD woke;
    while ((woke = WaitForMultipleObjects(2, events, FALSE, p->peer_count ? PEER_CHECK_MS : INFINITE)) != WAIT_OBJECT_0) {
        const ULONGLONG now = GetTickCount64(); BOOL more;
        if (woke == WAIT_FAILED) break;
        WSAResetEvent(p->arrived); /* Reset first: a read below sets it again if there's more. */
        more = pass_to_vm(p, now);
        for (int i = 0; i < p->peer_count; i++) more |= pass_to_device(p, &p->peers[i], now);
        if (more) WSASetEvent(p->arrived);
        if (now - checked < PEER_CHECK_MS) continue;
        checked = now;
        for (int i = p->peer_count - 1; i >= 0; i--) if (now - p->peers[i].used > PEER_IDLE_MS || !is_neighbor(ntohl(p->peers[i].device.sin_addr.s_addr))) { closesocket(p->peers[i].vm); p->peers[i] = p->peers[--p->peer_count]; }
    }
    return 0;
}

static void close_port(Port *p)
{
    if (p->thread) { SetEvent(p->stop); WaitForSingleObject(p->thread, INFINITE); CloseHandle(p->thread); }
    AcquireSRWLockExclusive(&g_lan_lock);
    for (Link *l = g_links; l; l = l->next) if (l->port == p) { cut_locked(l); l->port = NULL; }
    ReleaseSRWLockExclusive(&g_lan_lock);
    for (int i = 0; i < p->peer_count; i++) closesocket(p->peers[i].vm);
    if (p->listener != INVALID_SOCKET) closesocket(p->listener);
    if (p->arrived) WSACloseEvent(p->arrived);
    if (p->stop) CloseHandle(p->stop);
    free(p->peers); free(p->packet);
    free(p);
}

static Port *open_port(const LanForward *f)
{
    SOCKADDR_IN any = {0}; BOOL exclusive = TRUE; Port *p = calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->f = *f; any.sin_family = AF_INET; any.sin_port = htons((u_short)f->pc_port);
    p->listener = socket(AF_INET, f->udp ? SOCK_DGRAM : SOCK_STREAM, f->udp ? IPPROTO_UDP : IPPROTO_TCP); p->arrived = WSACreateEvent(); p->stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (f->udp) { p->peers = calloc(MAX_PEERS, sizeof(*p->peers)); p->packet = malloc(PACKET_SIZE); }
    if (p->listener != INVALID_SOCKET && p->arrived && p->stop && (!f->udp || (p->peers && p->packet)) && !setsockopt(p->listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&exclusive, sizeof(exclusive)) &&
        (f->udp || !setsockopt(p->listener, SOL_SOCKET, SO_CONDITIONAL_ACCEPT, (const char *)&exclusive, sizeof(exclusive))) &&
        !bind(p->listener, (SOCKADDR *)&any, sizeof(any)) && !WSAEventSelect(p->listener, p->arrived, f->udp ? FD_READ : FD_ACCEPT) && (f->udp || !listen(p->listener, 16))) {
        if (f->udp) set_up_udp(p->listener);
        p->thread = CreateThread(NULL, LINK_STACK, f->udp ? udp_thread : listen_thread, p, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    }
    if (p->thread) return p;
    close_port(p);
    return NULL;
}

static BOOL same_forward(const LanForward *a, const LanForward *b) { return a->vm == b->vm && a->vm_ip == b->vm_ip && a->vm_port == b->vm_port && a->pc_port == b->pc_port && a->udp == b->udp && a->device_count == b->device_count && !memcmp(a->devices, b->devices, a->device_count * sizeof(*a->devices)); }

static BOOL set_lan_state(int i, const LanForward *f, int state)
{
    BOOL changed;
    AcquireSRWLockExclusive(&g_lan_lock);
    changed = i >= g_lan_state_count || g_lan_states[i].vm != f->vm || g_lan_states[i].vm_port != f->vm_port || g_lan_states[i].pc_port != f->pc_port || g_lan_states[i].udp != f->udp || g_lan_states[i].state != state;
    g_lan_states[i].vm = f->vm; g_lan_states[i].vm_port = f->vm_port; g_lan_states[i].pc_port = f->pc_port; g_lan_states[i].udp = f->udp; g_lan_states[i].state = state;
    if (i >= g_lan_state_count) g_lan_state_count = i + 1;
    ReleaseSRWLockExclusive(&g_lan_lock);
    return changed;
}

int net_lan_state(UINT64 vm, int vm_port, BOOL udp)
{
    int state = LAN_CLOSED;
    AcquireSRWLockShared(&g_lan_lock);
    for (int i = 0; i < g_lan_state_count; i++) if (g_lan_states[i].vm == vm && g_lan_states[i].vm_port == vm_port && g_lan_states[i].udp == udp) state = g_lan_states[i].state;
    ReleaseSRWLockShared(&g_lan_lock);
    return state;
}

static void log_ports(const wchar_t *did, int count, int first)
{
    if (count == 1) ui_log(L"Network: %s port %d of this PC to your network.", did, first);
    else if (count) ui_log(L"Network: %s %d ports of this PC to your network, from port %d.", did, count, first);
}

static void cut_strangers(void)
{
    UINT32 ips[MAX_LINKS]; int count = 0;
    AcquireSRWLockShared(&g_lan_lock);
    for (const Link *l = g_links; l && count < MAX_LINKS; l = l->next) ips[count++] = l->ip;
    ReleaseSRWLockShared(&g_lan_lock);
    for (int i = 0; i < count; i++) {
        if (is_neighbor(ips[i])) continue;
        AcquireSRWLockExclusive(&g_lan_lock);
        for (Link *l = g_links; l; l = l->next) if (l->ip == ips[i]) cut_locked(l);
        ReleaseSRWLockExclusive(&g_lan_lock);
    }
}

static void update_nets_and_cut_strangers(BOOL *home, BOOL *vpn, wchar_t *vpn_addresses, size_t cap)
{
    Net nets[MAX_NETS]; const int n = read_nets(nets, MAX_NETS); BOOL same; size_t used = 0;
    *home = *vpn = FALSE; vpn_addresses[0] = 0;
    for (int i = 0; i < n; i++) {
        *home |= nets[i].trusted; *vpn |= nets[i].vpn;
        if (nets[i].vpn && used + 17 < cap) used += swprintf_s(vpn_addresses + used, cap - used, L"%s%u.%u.%u.%u", used ? L"," : L"", nets[i].own >> 24, nets[i].own >> 16 & 255, nets[i].own >> 8 & 255, nets[i].own & 255);
    }
    AcquireSRWLockExclusive(&g_lan_lock);
    same = n == g_net_count && !memcmp(nets, g_nets, n * sizeof(*nets));
    memcpy(g_nets, nets, n * sizeof(*nets)); g_net_count = n;
    ReleaseSRWLockExclusive(&g_lan_lock);
    if (!same) cut_strangers();
}

static size_t list_ports(const LanForward *want, int count, BOOL udp, wchar_t *out, size_t cap)
{
    size_t used = 0;
    out[0] = 0;
    for (int i = 0; i < count; i++) if (want[i].udp == udp) used += swprintf_s(out + used, cap - used, used ? L",%d" : L"%d", want[i].pc_port);
    return used;
}

BOOL net_lan_update(const LanForward *want, int count)
{
    static LanForward last[NETGATE_MAX_RULES]; static int last_count = -1; static ULONGLONG checked;
    typedef struct { wchar_t tcp[NETGATE_MAX_RULES * 6 + 1], udp[NETGATE_MAX_RULES * 6 + 1], vpn[256]; } Allowed;
    static Allowed allowed, wanted; static BOOL fw_stale = TRUE; static wchar_t addresses[2][16]; wchar_t address[16]; BOOL home = FALSE, vpn = FALSE;
    const ULONGLONG now = GetTickCount64(); BOOL same = count == last_count, open, fw_ok = TRUE, changed = FALSE; int kept = 0, closed = 0, opened = 0, first = 0;
    if (count > NETGATE_MAX_RULES) count = NETGATE_MAX_RULES;
    for (int i = 0; i < count && same; i++) same = same_forward(&want[i], &last[i]);
    if (same && (!count || now - checked < LAN_RETRY_MS)) return FALSE;
    ZeroMemory(&wanted, sizeof(wanted));
    if (count) {
        update_nets_and_cut_strangers(&home, &vpn, wanted.vpn, ARRAYSIZE(wanted.vpn));
        for (int i = 0; i < 2; i++) { net_lan_address(i, address); changed |= wcscmp(address, addresses[i]) != 0; wcscpy_s(addresses[i], 16, address); }
    }
    open = home || vpn;
    if (!open) wanted.vpn[0] = 0;
    for (int i = 0; i < g_port_count; i++) {
        BOOL keep = FALSE;
        for (int k = 0; k < count && open; k++) keep |= same_forward(&g_ports[i]->f, &want[k]);
        if (keep) g_ports[kept++] = g_ports[i];
        else { if (!closed++) first = g_ports[i]->f.pc_port; close_port(g_ports[i]); }
    }
    g_port_count = kept;
    log_ports(L"closed", closed, first);
    if (open) { list_ports(want, count, FALSE, wanted.tcp, ARRAYSIZE(wanted.tcp)); list_ports(want, count, TRUE, wanted.udp, ARRAYSIZE(wanted.udp)); }
    if (fw_stale || memcmp(&wanted, &allowed, sizeof(wanted))) {
        fw_ok = replace_fw_rules(wanted.tcp, wanted.udp, wanted.vpn);
        allowed = wanted;
        fw_stale = !fw_ok;
        if (!fw_ok) { while (g_port_count) close_port(g_ports[--g_port_count]); if (!count) ui_log(L"Network: couldn't remove the Windows Firewall rule \"%s\".", LAN_RULE); }
    }
    for (int i = 0; i < count; i++) {
        int state = !open ? LAN_PUBLIC_NETWORK : !fw_ok ? LAN_FIREWALL_FAILED : LAN_PORT_TAKEN;
        for (int k = 0; k < g_port_count; k++) if (same_forward(&g_ports[k]->f, &want[i])) state = home ? LAN_OPEN : LAN_OPEN_ON_VPN_ONLY;
        if (state == LAN_PORT_TAKEN) {
            Port *p = open_port(&want[i]);
            if (p) { g_ports[g_port_count++] = p; state = home ? LAN_OPEN : LAN_OPEN_ON_VPN_ONLY; if (!opened++) first = want[i].pc_port; }
        }
        changed |= set_lan_state(i, &want[i], state);
    }
    log_ports(L"opened", opened, first);
    AcquireSRWLockExclusive(&g_lan_lock); changed |= g_lan_state_count != count; g_lan_state_count = count; ReleaseSRWLockExclusive(&g_lan_lock);
    if (count) memcpy(last, want, count * sizeof(*last));
    last_count = count; checked = now;
    return changed;
}
