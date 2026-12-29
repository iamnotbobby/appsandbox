#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <wbemidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <intrin.h>
#include "netgate.h"
#include "hcn_network.h"
#include "net_folder.h"
#include "net_shared.h"
#include "net_dns.h"
#include "net_lan.h"
#include "../core/api_json.h"
#include "ui.h"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "rpcrt4.lib")

#define RULE_PREFIX  L"AppSandboxGate-"
#define OLD_PREFIX   L"Gatekeeper-"
#define MAX_APPLIED  4096
#define MAX_ANSWERS  1024
#define MAX_NAMES    4096
#define MAX_OWN      64
#define MAX_SLOTS    32
#define MAX_VM_MODES 256
#define GUEST_FALLBACK_DNS IP4(8,8,8,8)

static Range g_vm_net;
static const Range LOCAL_NETS[] = { LOCAL_RANGES };
static const Range HOME_NETS[] = { HOME_RANGES };
#define THIS_PC_MARKER IP4(0,0,0,1)
#define INTO_VM_MARKER IP4(0,0,0,0)

typedef struct { UINT64 vm; UINT32 ip; int port; BOOL udp, allow, temporary; int seq; } Applied;
typedef struct { NetGateAnswer view; UINT32 ips[64]; int ip_count; } Answer;
typedef struct { NetGateRequest view; UINT32 ips[16]; int ip_count; UINT32 vm_ip; int vm_port; } Waiting;
#define SAVED_SITE 0
typedef struct { UINT64 vm; UINT32 ip; ULONGLONG at; BOOL from_windows; wchar_t site[254]; } Name;

enum { OPEN_NONE, OPEN_ALL, OPEN_TUNNEL };
typedef struct { UINT64 vm; UINT32 ip; BOOL used, ready; int inspect, open; } Slot;
typedef struct { UINT64 vm; int mode; } VmMode;

enum { RULES_LOADED, RULES_NO_FOLDER, RULES_UNREADABLE };
enum { JOB_ADD, JOB_PRUNE, JOB_MODE, JOB_SLOT, JOB_SLOT_FREE };
typedef struct Job { struct Job *next; int type, target; } Job;

static SRWLOCK g_lock = SRWLOCK_INIT;
static CONDITION_VARIABLE g_wake = CONDITION_VARIABLE_INIT;
static Job *g_jobs, *g_jobs_tail;
static LONG64 g_jobs_added, g_jobs_finished; static BOOL g_firewall_failed;
static CONDITION_VARIABLE g_job_finished = CONDITION_VARIABLE_INIT;
static BOOL g_stop, g_started;
static BOOL g_poke, g_beat;
static CONDITION_VARIABLE g_net_wake = CONDITION_VARIABLE_INIT;
static LONG64 g_vm_luid;
static HANDLE g_address_watch;
static HANDLE g_worker, g_dns_thread, g_drop_thread, g_lookup_thread, g_secure_event, g_pktmon;
static PTP_POOL g_pool; static PTP_CLEANUP_GROUP g_group; static TP_CALLBACK_ENVIRON g_env;
static NetGateCallback g_callback; static void *g_callback_context;

static int g_mode = NETGATE_ASK, g_next_id, g_next_seq;
static Applied g_applied[MAX_APPLIED]; static int g_applied_count;
static Answer g_answers[MAX_ANSWERS]; static int g_answer_count;
static Waiting g_waiting[NETGATE_MAX_WAITING]; static int g_waiting_count;
static UINT32 g_stopped_ip; static ULONGLONG g_ignore_late_drops_until;
static NetGateRule g_rules[NETGATE_MAX_RULES]; static int g_rule_count;
static NetGateReplaced g_replaced[NETGATE_MAX_REPLACED]; static int g_replaced_count;
static int g_rules_unread;
static BOOL g_save_failed;
static Slot g_slots[MAX_SLOTS]; static CONDITION_VARIABLE g_slot_ready = CONDITION_VARIABLE_INIT;
static struct { UINT32 ips[NETGATE_MAX_RULES]; int count; } g_home_open[MAX_SLOTS];
static VmMode g_vm_modes[MAX_VM_MODES]; static int g_vm_mode_count;
static Name *g_names; static int g_name_count;
static struct { UINT32 ip; int port; ULONGLONG at; } g_logged[256];
static NetGateStatus g_status = { FALSE, NETGATE_ASK, L"Setting up", L"" };
static BOOL g_drops_running, g_dns_running; static wchar_t g_drops_error[128];
static ULONGLONG g_vm_traffic, g_watch_adapter_until;

static void changed(void)
{
    NetGateCallback cb; void *context;
    AcquireSRWLockShared(&g_lock);
    cb = g_callback; context = g_callback_context;
    ReleaseSRWLockShared(&g_lock);
    if (cb) cb(context);
}

static void wake_worker(BOOL check)
{
    AcquireSRWLockExclusive(&g_lock);
    if (check) g_poke = TRUE; else g_beat = TRUE;
    WakeConditionVariable(&g_wake);
    ReleaseSRWLockExclusive(&g_lock);
}

static UINT64 vm_luid(void) { return (UINT64)InterlockedCompareExchange64(&g_vm_luid, 0, 0); }

static BOOL wait_for_network(void)
{
    BOOL run;
    AcquireSRWLockExclusive(&g_lock);
    while (!g_stop && !g_vm_luid) SleepConditionVariableSRW(&g_net_wake, &g_lock, INFINITE, 0);
    run = !g_stop;
    ReleaseSRWLockExclusive(&g_lock);
    return run;
}

static void ip_text(UINT32 ip, wchar_t out[16])
{
    swprintf_s(out, 16, L"%u.%u.%u.%u", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
}

static BOOL parse_ip(const wchar_t *text, UINT32 *ip)
{
    IN_ADDR a; wchar_t back[16];
    if (InetPtonW(AF_INET, text, &a) != 1) return FALSE;
    *ip = ntohl(a.s_addr);
    ip_text(*ip, back);
    return !wcscmp(back, text);
}

static BOOL in_ranges(UINT32 ip, const Range *r, int n)
{
    for (int i = 0; i < n; i++) if (ip >= r[i].lo && ip <= r[i].hi) return TRUE;
    return FALSE;
}

static UINT32 vm_gateway(void) { return g_vm_net.lo + 1; }
static BOOL is_gateway(UINT32 ip) { return ip == vm_gateway(); }
BOOL netgate_is_vm_network(UINT32 ip) { return in_ranges(ip, &g_vm_net, 1); }
static BOOL is_vm(UINT32 ip) { return netgate_is_vm_network(ip) && !is_gateway(ip); }

static BOOL set_vm_network(const char *first_three_numbers)
{
    char text[16]; IN_ADDR net;
    if (sprintf_s(text, sizeof(text), "%s.0", first_three_numbers) < 0 || inet_pton(AF_INET, text, &net) != 1) return FALSE;
    g_vm_net.lo = ntohl(net.s_addr); g_vm_net.hi = g_vm_net.lo | 0xFF;
    return TRUE;
}

static int own_addresses(UINT32 *out, int cap, UINT64 *luid)
{
    ULONG size = 32768; int n = 0;
    IP_ADAPTER_ADDRESSES *all = NULL;
    if (luid) *luid = 0;
    for (int tries = 0; tries < 4; tries++) {
        ULONG r;
        free(all);
        all = malloc(size);
        if (!all) return -1;
        r = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, NULL, all, &size);
        if (r == NO_ERROR) break;
        if (r != ERROR_BUFFER_OVERFLOW || tries == 3) { free(all); return -1; }
    }
    for (IP_ADAPTER_ADDRESSES *a = all; a; a = a->Next) {
        if (luid && a->FriendlyName && !wcscmp(a->FriendlyName, HCN_NAT_ADAPTER)) *luid = a->Luid.Value;
        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next) {
            if (u->Address.lpSockaddr->sa_family != AF_INET) continue;
            UINT32 ip = ntohl(((SOCKADDR_IN *)u->Address.lpSockaddr)->sin_addr.s_addr);
            if (ip >> 24 == 127) continue;
            if (n == cap) { free(all); return -1; }
            out[n++] = ip;
        }
    }
    free(all);
    return n;
}

static UINT32 find_gateway(void)
{
    UINT32 own[MAX_OWN]; int n = own_addresses(own, MAX_OWN, NULL);
    for (int i = 0; i < n; i++) if (is_gateway(own[i])) return own[i];
    return 0;
}

static BOOL is_own(UINT32 ip)
{
    static SRWLOCK cache_lock = SRWLOCK_INIT; static UINT32 own[MAX_OWN]; static int own_count; static ULONGLONG own_at;
    BOOL found = FALSE;
    AcquireSRWLockExclusive(&cache_lock);
    if (!own_at || GetTickCount64() - own_at > 2000) {
        UINT32 now[MAX_OWN] = {0}; int n = own_addresses(now, MAX_OWN, NULL);
        if (n >= 0) { memcpy(own, now, sizeof(own)); own_count = n; own_at = GetTickCount64(); }
    }
    if (!own_at) found = TRUE;
    for (int i = 0; i < own_count; i++) if (own[i] == ip) found = TRUE;
    ReleaseSRWLockExclusive(&cache_lock);
    return found;
}

static BOOL is_local(UINT32 ip)
{
    return ip == 0xFFFFFFFF || netgate_is_vm_network(ip) || in_ranges(ip, LOCAL_NETS, ARRAYSIZE(LOCAL_NETS)) || is_own(ip);
}

static BOOL is_home(UINT32 ip)
{
    return in_ranges(ip, HOME_NETS, ARRAYSIZE(HOME_NETS)) && !netgate_is_vm_network(ip) && !is_own(ip);
}

ASB_API BOOL netgate_is_home_address(const wchar_t *target)
{
    UINT32 ip;
    return parse_ip(target, &ip) && is_home(ip);
}

static BOOL is_pc_target(const wchar_t *target) { return !wcscmp(target, NETGATE_THIS_PC); }

static BOOL is_from_network(const wchar_t *target) { return !wcscmp(target, NETGATE_FROM_NETWORK); }
ASB_API BOOL netgate_is_incoming(const wchar_t *target) { return !wcscmp(target, NETGATE_FROM_PC) || is_from_network(target); }
ASB_API BOOL netgate_vm_port_refused(int port) { return netgate_first_port(port) <= HELPER_PORT && netgate_last_port(port) >= HELPER_PORT; }

ASB_API BOOL netgate_pc_port_refused(int port, BOOL udp)
{
    const int first = netgate_first_port(port), last = netgate_last_port(port);
    return udp && ((first <= 53 && last >= 53) || (first <= 67 && last >= 67));
}

ASB_API BOOL netgate_is_pc_address(const wchar_t *target)
{
    UINT32 ip;
    return !_wcsicmp(target, L"localhost") || (parse_ip(target, &ip) && (ip >> 24 == 127 || is_gateway(ip) || is_own(ip)));
}

ASB_API BOOL netgate_pc_address(wchar_t out[16])
{
    const UINT32 ip = find_gateway();
    out[0] = 0;
    if (ip) ip_text(ip, out);
    return ip != 0;
}

static BOOL ports_include(int ports, int port) { return netgate_first_port(ports) <= netgate_first_port(port) && netgate_last_port(port) <= netgate_last_port(ports); }
static BOOL valid_ports(int port) { return netgate_ports(netgate_first_port(port), netgate_last_port(port)) == port && port; }
static int port_count(int port) { return netgate_last_port(port) - netgate_first_port(port) + 1; }

static void ports_text(int port, wchar_t out[12])
{
    if (netgate_first_port(port) == netgate_last_port(port)) swprintf_s(out, 12, L"%d", port);
    else swprintf_s(out, 12, L"%d-%d", netgate_first_port(port), netgate_last_port(port));
}

static BOOL can_be_device(UINT32 ip) { return in_ranges(ip, DEVICE_NETS, ARRAYSIZE(DEVICE_NETS)) && !netgate_is_vm_network(ip); }

static BOOL read_and_tidy_devices(const wchar_t *text, UINT32 *ips, int *count, wchar_t tidy[NETGATE_DEVICES_TEXT])
{
    wchar_t one[16]; UINT32 ip;
    tidy[0] = 0; *count = 0;
    for (;;) {
        size_t n; BOOL known = FALSE;
        text += wcsspn(text, L" ,;\t");
        if (!*text) return TRUE;
        n = wcscspn(text, L" ,;\t");
        if (n >= ARRAYSIZE(one)) return FALSE;
        wmemcpy(one, text, n); one[n] = 0; text += n;
        if (!parse_ip(one, &ip) || !can_be_device(ip)) return FALSE;
        for (int i = 0; i < *count; i++) known |= ips[i] == ip;
        if (known) continue;
        if (*count == NETGATE_MAX_DEVICES) return FALSE;
        if (*count) wcscat_s(tidy, NETGATE_DEVICES_TEXT, L", ");
        wcscat_s(tidy, NETGATE_DEVICES_TEXT, one);
        ips[(*count)++] = ip;
    }
}

static BOOL valid_lan_rule(const NetGateRule *r)
{
    UINT32 ips[NETGATE_MAX_DEVICES]; int n; wchar_t same[NETGATE_DEVICES_TEXT];
    return r->pc_port >= 1 && r->pc_port + port_count(r->port) - 1 <= 65535 && port_count(r->port) <= NETGATE_LAN_PORTS && read_and_tidy_devices(r->devices, ips, &n, same);
}

static BOOL valid_site(const wchar_t *s)
{
    int label = 0, dots = 0; size_t len = wcslen(s);
    if (!len || len > 253) return FALSE;
    for (; *s; s++) {
        if (*s == L'.') { if (!label) return FALSE; label = 0; dots++; }
        else if ((*s >= L'a' && *s <= L'z') || (*s >= L'0' && *s <= L'9') || *s == L'-' || *s == L'_') { if (++label > 63) return FALSE; }
        else return FALSE;
    }
    return label && dots;
}

static BOOL valid_rule(const NetGateRule *r)
{
    UINT32 ip;
    if (!valid_ports(r->port)) return FALSE;
    if (netgate_is_incoming(r->target)) return r->vm && r->allow && !netgate_vm_port_refused(r->port) && (!is_from_network(r->target) || valid_lan_rule(r));
    if (is_pc_target(r->target)) return r->vm && !netgate_pc_port_refused(r->port, r->udp);
    if (parse_ip(r->target, &ip)) return !is_local(ip) || (r->vm && is_home(ip));
    if (wcsspn(r->target, L"0123456789.") == wcslen(r->target)) return FALSE;
    return valid_site(wcsncmp(r->target, L"*.", 2) ? r->target : r->target + 2);
}

static BOOL rule_matches(const NetGateRule *r, const wchar_t *site, const wchar_t *address, int port, BOOL udp)
{
    if (!ports_include(r->port, port) || r->udp != udp || netgate_is_incoming(r->target)) return FALSE;
    if (address && !wcscmp(r->target, address)) return TRUE;
    if (!site || !site[0]) return FALSE;
    if (!wcsncmp(r->target, L"*.", 2)) {
        size_t s = wcslen(site), t = wcslen(r->target + 1);
        return s > t && !wcscmp(site + s - t, r->target + 1);
    }
    return !wcscmp(r->target, site);
}

static void push_job(int type, int target)
{
    Job *j = calloc(1, sizeof(*j));
    if (!j) return;
    j->type = type; j->target = target;
    if (g_jobs_tail) g_jobs_tail->next = j; else g_jobs = j;
    g_jobs_tail = j; g_jobs_added++;
    WakeConditionVariable(&g_wake);
}

static int vm_mode_locked(UINT64 vm)
{
    for (int i = 0; i < g_vm_mode_count; i++) if (g_vm_modes[i].vm == vm) return g_vm_modes[i].mode;
    return NETGATE_DEFAULT;
}

static int slot_mode_locked(const Slot *s)
{
    int mode = vm_mode_locked(s->vm);
    return mode == NETGATE_DEFAULT ? g_mode : mode;
}

static int mode_for_claimed_address_locked(UINT32 ip)
{
    for (int i = 0; i < MAX_SLOTS; i++) if (g_slots[i].used && g_slots[i].ip == ip) return slot_mode_locked(&g_slots[i]);
    return g_mode;
}

static UINT64 vm_at_locked(UINT32 ip)
{
    for (int i = 0; i < MAX_SLOTS; i++) if (g_slots[i].used && g_slots[i].ip == ip) return g_slots[i].vm;
    return 0;
}

static NetGateRule *find_rule_locked(UINT64 vm, const wchar_t *target, int port, BOOL udp)
{
    for (int i = 0; i < g_rule_count; i++) if (g_rules[i].vm == vm && g_rules[i].port == port && g_rules[i].udp == udp && !wcscmp(g_rules[i].target, target)) return &g_rules[i];
    return NULL;
}

static BOOL rule_covers_locked(const NetGateRule *r, UINT64 vm)
{
    return r->vm == vm || (!r->vm && !find_rule_locked(vm, r->target, r->port, r->udp));
}

static UINT32 slots_locked(BOOL ready_only)
{
    UINT32 mask = 0;
    for (int i = 0; i < MAX_SLOTS; i++) if (g_slots[i].used && (g_slots[i].ready || !ready_only)) mask |= 1u << i;
    return mask;
}

static void set_vm_mode_locked(UINT64 vm, int mode)
{
    int i = 0;
    while (i < g_vm_mode_count && g_vm_modes[i].vm != vm) i++;
    if (i == MAX_VM_MODES && mode != NETGATE_DEFAULT) i = 0;
    if (i < g_vm_mode_count) memmove(&g_vm_modes[i], &g_vm_modes[i + 1], (--g_vm_mode_count - i) * sizeof(*g_vm_modes));
    if (mode == NETGATE_DEFAULT) return;
    g_vm_modes[g_vm_mode_count].vm = vm; g_vm_modes[g_vm_mode_count++].mode = mode;
}

static void free_slot_locked(int slot)
{
    int kept = 0;
    for (int i = 0; i < g_applied_count; i++) if (g_applied[i].vm != g_slots[slot].vm) g_applied[kept++] = g_applied[i];
    g_applied_count = kept;
    ZeroMemory(&g_slots[slot], sizeof(*g_slots));
    push_job(JOB_SLOT_FREE, slot);
}

static void drop_unasked_locked(void)
{
    for (int i = 0; i < g_waiting_count; ) {
        if (mode_for_claimed_address_locked(g_waiting[i].vm_ip) != NETGATE_ASK) memmove(&g_waiting[i], &g_waiting[i + 1], (--g_waiting_count - i) * sizeof(*g_waiting));
        else i++;
    }
}

static BOOL only_for_allow_all(const Applied *a) { return a->temporary && !a->allow; }

static Applied *find_applied(UINT64 vm, UINT32 ip, int port, BOOL udp)
{
    for (int i = 0; i < g_applied_count; i++)
        if (g_applied[i].vm == vm && g_applied[i].ip == ip && ports_include(g_applied[i].port, port) && g_applied[i].udp == udp && !only_for_allow_all(&g_applied[i])) return &g_applied[i];
    return NULL;
}

static BOOL apply_locked(UINT64 vm, BOOL allow, UINT32 ip, int port, BOOL udp, BOOL temporary)
{
    for (int i = 0; i < g_applied_count; i++) {
        Applied *a = &g_applied[i];
        if (a->vm != vm || a->ip != ip || a->port != port || a->udp != udp || a->allow != allow || (!allow && a->temporary != temporary)) continue;
        if (!temporary) a->temporary = FALSE;
        return TRUE;
    }
    if (g_applied_count == MAX_APPLIED) return FALSE;
    Applied *a = &g_applied[g_applied_count++];
    a->vm = vm; a->ip = ip; a->port = port; a->udp = udp; a->allow = allow; a->temporary = temporary; a->seq = ++g_next_seq;
    push_job(JOB_ADD, a->seq);
    return TRUE;
}

static BOOL apply_rule_to_locked(const NetGateRule *r, UINT32 ip)
{
    BOOL ok = TRUE;
    for (int i = 0; i < MAX_SLOTS; i++)
        if (g_slots[i].used && rule_covers_locked(r, g_slots[i].vm) && !apply_locked(g_slots[i].vm, r->allow, ip, r->port, r->udp, FALSE)) ok = FALSE;
    return ok;
}

static BOOL first_with_this_site(int name)
{
    for (int i = 0; i < name; i++) if (!wcscmp(g_names[i].site, g_names[name].site)) return FALSE;
    return TRUE;
}

static void start_site(const wchar_t *site);

static void apply_rule_locked(const NetGateRule *r)
{
    const BOOL whole_domain = !wcsncmp(r->target, L"*.", 2); UINT32 ip;
    if (netgate_is_incoming(r->target)) { apply_rule_to_locked(r, INTO_VM_MARKER); return; }
    if (is_pc_target(r->target)) { apply_rule_to_locked(r, THIS_PC_MARKER); return; }
    if (parse_ip(r->target, &ip)) { apply_rule_to_locked(r, ip); return; }
    if (!whole_domain) start_site(r->target);
    for (int k = 0; k < g_name_count; k++) {
        if (!rule_matches(r, g_names[k].site, NULL, r->port, r->udp)) continue;
        if ((g_names[k].from_windows || !r->allow) && !is_local(g_names[k].ip)) apply_rule_to_locked(r, g_names[k].ip);
        if (whole_domain && first_with_this_site(k)) start_site(g_names[k].site);
    }
}

static void apply_saved_locked(void)
{
    for (int i = 0; i < g_rule_count; i++) apply_rule_locked(&g_rules[i]);
}

static Answer *find_answer(UINT64 vm, const wchar_t *title, int port, BOOL udp)
{
    for (int i = 0; i < g_answer_count; i++)
        if (g_answers[i].view.vm == vm && g_answers[i].view.port == port && g_answers[i].view.udp == udp && !wcscmp(g_answers[i].view.title, title)) return &g_answers[i];
    return NULL;
}

static const Answer *find_answer_covering_port(UINT64 vm, const wchar_t *title, int port, BOOL udp)
{
    const Answer *exact = find_answer(vm, title, port, udp);
    for (int i = 0; i < g_answer_count && !exact; i++)
        if (g_answers[i].view.vm == vm && ports_include(g_answers[i].view.port, port) && g_answers[i].view.udp == udp && !wcscmp(g_answers[i].view.title, title)) exact = &g_answers[i];
    return exact;
}

static BOOL answered_block(UINT64 vm, const wchar_t *title, int port, BOOL udp)
{
    const Answer *a = find_answer_covering_port(vm, title, port, udp);
    return a && !a->view.allow;
}

static void remove_answer_locked(Answer *a)
{
    memmove(a, a + 1, (g_answers + --g_answer_count - a) * sizeof(*a));
}

static void add_answer_ip(Answer *a, UINT32 ip)
{
    for (int i = 0; i < a->ip_count; i++) if (a->ips[i] == ip) return;
    if (a->ip_count == ARRAYSIZE(a->ips)) memmove(a->ips, a->ips + 1, --a->ip_count * sizeof(*a->ips));
    a->ips[a->ip_count++] = ip;
}

static BOOL is_running_locked(UINT64 vm)
{
    for (int i = 0; i < MAX_SLOTS; i++) if (g_slots[i].used && g_slots[i].vm == vm) return TRUE;
    return FALSE;
}

static BOOL apply_answer_locked(Answer *a)
{
    BOOL ok = TRUE;
    if (!is_running_locked(a->view.vm)) return TRUE;
    for (int i = 0; i < g_name_count; i++)
        if (g_names[i].vm == a->view.vm && (g_names[i].from_windows || !a->view.allow) && !wcscmp(g_names[i].site, a->view.title) && !is_local(g_names[i].ip)) add_answer_ip(a, g_names[i].ip);
    for (int i = 0; i < a->ip_count; i++) if (!apply_locked(a->view.vm, a->view.allow, a->ips[i], a->view.port, a->view.udp, TRUE)) ok = FALSE;
    return ok;
}

static BOOL still_answered(const Applied *e)
{
    for (int i = 0; i < g_answer_count; i++) {
        const Answer *a = &g_answers[i];
        if (a->view.vm != e->vm || a->view.port != e->port || a->view.udp != e->udp || a->view.allow != e->allow) continue;
        for (int k = 0; k < a->ip_count; k++) if (a->ips[k] == e->ip) return TRUE;
    }
    return FALSE;
}

static void drop_unanswered_locked(void)
{
    int kept = 0;
    for (int i = 0; i < g_applied_count; i++) if (!g_applied[i].temporary || still_answered(&g_applied[i])) g_applied[kept++] = g_applied[i];
    if (kept == g_applied_count) return;
    g_applied_count = kept;
    push_job(JOB_PRUNE, 0);
}

static void apply_everything_locked(void)
{
    apply_saved_locked();
    for (int i = 0; i < g_answer_count; i++) apply_answer_locked(&g_answers[i]);
}

static void rebuild_locked(void)
{
    g_applied_count = 0;
    push_job(JOB_PRUNE, 0);
    apply_everything_locked();
    push_job(JOB_MODE, 0);
}

static void restore_locked(void)
{
    while (g_jobs) { Job *j = g_jobs; g_jobs = j->next; free(j); g_jobs_finished++; }
    g_jobs_tail = NULL;
    for (int i = 0; i < MAX_SLOTS; i++) if (g_slots[i].used && !g_slots[i].ready) push_job(JOB_SLOT, i);
    for (int i = 0; i < g_applied_count; i++) push_job(JOB_ADD, g_applied[i].seq);
    apply_saved_locked();
    push_job(JOB_MODE, 0);
}

static const wchar_t *MODE_NAMES[] = { L"ask", L"allow", L"block" };

#define MAX_RULES_FILE (8 * 1024 * 1024)
#define OLD_RULES L"network-rules.txt"
static BOOL rules_path(wchar_t *out, size_t cap) { return net_folder_file(L"network-rules.json", out, cap); }

static BOOL was_replaced_by(const NetGateReplaced *old, UINT64 vm, const wchar_t *target, int port, BOOL udp)
{
    return old->rule.vm == vm && old->rule.port == port && old->rule.udp == udp && !wcscmp(old->by, target);
}

static void forget_replaced_locked(UINT64 vm, const wchar_t *target, int port, BOOL udp)
{
    int kept = 0;
    for (int i = 0; i < g_replaced_count; i++) if (!was_replaced_by(&g_replaced[i], vm, target, port, udp)) g_replaced[kept++] = g_replaced[i];
    g_replaced_count = kept;
}

static void drop_orphaned_replaced_locked(void)
{
    int kept = 0;
    for (int i = 0; i < g_replaced_count; i++) if (find_rule_locked(g_replaced[i].rule.vm, g_replaced[i].by, g_replaced[i].rule.port, g_replaced[i].rule.udp)) g_replaced[kept++] = g_replaced[i];
    g_replaced_count = kept;
}

static void remember_replaced_locked(const NetGateRule *old, const wchar_t *by)
{
    for (int i = 0; i < g_replaced_count; i++) if (was_replaced_by(&g_replaced[i], old->vm, by, old->port, old->udp) && !wcscmp(g_replaced[i].rule.target, old->target)) return;
    if (g_replaced_count == NETGATE_MAX_REPLACED) return;
    g_replaced[g_replaced_count].rule = *old;
    wcscpy_s(g_replaced[g_replaced_count++].by, ARRAYSIZE(g_replaced->by), by);
}

static BOOL write_rules_locked(void);

static int load_old_rules_locked(void)
{
    static NetGateRule rules_before[NETGATE_MAX_RULES]; static VmMode modes_before[MAX_VM_MODES]; static NetGateReplaced replaced_before[NETGATE_MAX_REPLACED]; const int rule_count = g_rule_count, mode_count = g_vm_mode_count, replaced_count = g_replaced_count;
    wchar_t path[MAX_PATH], line[1024]; FILE *f = NULL; errno_t error; BOOL failed;
    if (!net_folder_file(OLD_RULES, path, MAX_PATH)) return RULES_UNREADABLE;
    error = _wfopen_s(&f, path, L"rt, ccs=UTF-8");
    if (error || !f) return error == ENOENT ? RULES_LOADED : RULES_UNREADABLE;
    memcpy(rules_before, g_rules, sizeof(g_rules)); memcpy(modes_before, g_vm_modes, sizeof(g_vm_modes)); memcpy(replaced_before, g_replaced, sizeof(g_replaced));
    g_rule_count = g_vm_mode_count = g_replaced_count = 0;
    while (fgetws(line, ARRAYSIZE(line), f)) {
        NetGateRule r = {0}; wchar_t action[8] = L"", proto[8] = L"", day[12] = L"", time[8] = L"", by[256] = L""; const wchar_t *text = line; UINT64 vm; int at = 0;
        if (swscanf_s(line, L"vm %7ls %llx", action, 8, &vm) == 2) {
            for (int m = 0; m < ARRAYSIZE(MODE_NAMES); m++) if (!wcscmp(action, MODE_NAMES[m])) set_vm_mode_locked(vm, m);
            continue;
        }
        if (swscanf_s(line, L"was %255ls %n", by, 256, &at) == 1) text += at;
        at = 0;
        if (swscanf_s(text, L"only %16llx %n", &r.vm, &at) == 1 && (!r.vm || !at)) continue;
        if (swscanf_s(text + at, L"%7ls %7ls %d %255ls %11ls %7ls", action, 8, proto, 8, &r.port, r.target, 256, day, 12, time, 8) < 4 || r.port > 65535) continue;
        r.allow = !wcscmp(action, L"allow"); r.udp = !wcscmp(proto, L"UDP");
        if ((!r.allow && wcscmp(action, L"block")) || (!r.udp && wcscmp(proto, L"TCP")) || !valid_rule(&r)) continue;
        swprintf_s(r.added, ARRAYSIZE(r.added), L"%s %s", day, time);
        if (by[0]) remember_replaced_locked(&r, by);
        else if (g_rule_count < NETGATE_MAX_RULES) g_rules[g_rule_count++] = r;
    }
    drop_orphaned_replaced_locked();
    failed = ferror(f);
    fclose(f);
    if (!failed) { g_save_failed = !write_rules_locked(); return RULES_LOADED; }
    memcpy(g_rules, rules_before, sizeof(g_rules)); memcpy(g_vm_modes, modes_before, sizeof(g_vm_modes)); memcpy(g_replaced, replaced_before, sizeof(g_replaced));
    g_rule_count = rule_count; g_vm_mode_count = mode_count; g_replaced_count = replaced_count;
    return RULES_UNREADABLE;
}

static void clean_text(const wchar_t *text, wchar_t *out, size_t cap)
{
    size_t n = 0;
    while (*text == L' ') text++;
    for (; *text; text++) {
        const BOOL pair = IS_HIGH_SURROGATE(*text) && IS_LOW_SURROGATE(text[1]);
        if (n + (pair ? 2 : 1) >= cap) break;
        if (pair) { out[n++] = *text++; out[n++] = *text; }
        else if (*text < 0xD800 || *text > 0xDFFF) out[n++] = *text < 32 || *text == 127 ? L' ' : *text;
    }
    while (n && out[n - 1] == L' ') n--;
    out[n] = 0;
}

static BOOL read_rule_text(const ApiJson *json, int from, NetGateRule *r)
{
    wchar_t action[8], text[1024];
    if (!api_json_string(json, api_json_field(json, from, L"target"), r->target, ARRAYSIZE(r->target)) || !api_json_string(json, api_json_field(json, from, L"action"), action, 8)) return FALSE;
    _wcslwr_s(r->target, ARRAYSIZE(r->target));
    r->allow = !wcscmp(action, L"allow");
    if (is_from_network(r->target)) {
        const int devices = api_json_field(json, from, L"devices"); UINT32 ips[NETGATE_MAX_DEVICES]; int n;
        if (!api_json_int(json, api_json_field(json, from, L"pcPort"), &r->pc_port)) return FALSE;
        if (devices != -1 && (!api_json_string(json, devices, text, ARRAYSIZE(text)) || !read_and_tidy_devices(text, ips, &n, r->devices) || !n)) return FALSE;
    }
    if (!api_json_string(json, api_json_field(json, from, L"added"), r->added, ARRAYSIZE(r->added))) r->added[0] = 0;
    clean_text(api_json_string(json, api_json_field(json, from, L"description"), text, ARRAYSIZE(text)) ? text : L"", r->description, ARRAYSIZE(r->description));
    return (r->allow || !wcscmp(action, L"block")) && valid_rule(r);
}

static BOOL read_vm(const ApiJson *json, int from, UINT64 *vm)
{
    wchar_t id[17];
    if (!api_json_string(json, api_json_field(json, from, L"vm"), id, 17) || wcslen(id) != 16 || wcsspn(id, L"0123456789abcdefABCDEF") != 16) return FALSE;
    return (*vm = _wcstoui64(id, NULL, 16)) != 0;
}

static BOOL read_rule(const ApiJson *json, int from, NetGateRule *r)
{
    wchar_t proto[8]; int first, last;
    ZeroMemory(r, sizeof(*r));
    if (api_json_field(json, from, L"vm") != -1 && !read_vm(json, from, &r->vm)) return FALSE;
    if (!api_json_int(json, api_json_field(json, from, L"port"), &first)) return FALSE;
    last = first;
    if (api_json_field(json, from, L"portTo") != -1 && !api_json_int(json, api_json_field(json, from, L"portTo"), &last)) return FALSE;
    r->port = netgate_ports(first, last);
    if (!api_json_string(json, api_json_field(json, from, L"protocol"), proto, 8)) return FALSE;
    r->udp = !wcscmp(proto, L"UDP");
    return (r->udp || !wcscmp(proto, L"TCP")) && read_rule_text(json, from, r) && !find_rule_locked(r->vm, r->target, r->port, r->udp);
}

static char *read_file(FILE *f)
{
    char *bytes = NULL; long size;
    if (!fseek(f, 0, SEEK_END) && (size = ftell(f)) >= 0 && size <= MAX_RULES_FILE && !fseek(f, 0, SEEK_SET) && (bytes = calloc(size + 1, 1)) != NULL &&
        (fread(bytes, 1, size, f) != (size_t)size || strlen(bytes) != (size_t)size)) { free(bytes); bytes = NULL; }
    return bytes;
}

static BOOL read_rules_locked(const wchar_t *text)
{
    ApiJson json; const size_t length = wcslen(text); const int capacity = (int)length + 1; int rules, vms, skipped = 0; BOOL ok = FALSE;
    ApiJsonToken *tokens = malloc(capacity * sizeof(*tokens)), *t = tokens;
    if (tokens && api_json_parse(&json, text, tokens, capacity) && (rules = api_json_field(&json, 0, L"rules")) >= 0 && t[rules].type == API_JSON_ARRAY) {
        ok = TRUE;
        g_rule_count = g_vm_mode_count = g_replaced_count = 0;
        for (int i = rules + 1; i < t[rules].next; i = t[i].next) {
            NetGateRule r, old; int list;
            if (g_rule_count == NETGATE_MAX_RULES || !read_rule(&json, i, &r)) { skipped++; continue; }
            g_rules[g_rule_count++] = r;
            list = api_json_field(&json, i, L"replaced");
            if (list < 0 || t[list].type != API_JSON_ARRAY) continue;
            for (int k = list + 1; k < t[list].next; k = t[k].next) {
                old = r;
                if (read_rule_text(&json, k, &old)) remember_replaced_locked(&old, r.target); else skipped++;
            }
        }
        vms = api_json_field(&json, 0, L"vms");
        if (vms >= 0 && t[vms].type == API_JSON_ARRAY) for (int i = vms + 1; i < t[vms].next; i = t[i].next) {
            wchar_t mode[8]; UINT64 vm;
            if (!read_vm(&json, i, &vm) || !api_json_string(&json, api_json_field(&json, i, L"mode"), mode, 8)) { skipped++; continue; }
            for (int m = 0; m < ARRAYSIZE(MODE_NAMES); m++) if (!wcscmp(mode, MODE_NAMES[m])) set_vm_mode_locked(vm, m);
        }
        if (skipped) ui_log(L"Network: skipped %d invalid entries in the rules file.", skipped);
    }
    free(tokens);
    return ok;
}

static errno_t read_rules_file(const wchar_t *path, wchar_t **text)
{
    FILE *f = NULL; char *bytes; errno_t error = _wfopen_s(&f, path, L"rb");
    *text = NULL;
    if (error || !f) return error ? error : EIO;
    bytes = read_file(f);
    fclose(f);
    if (bytes) *text = api_json_wide(strncmp(bytes, "\xEF\xBB\xBF", 3) ? bytes : bytes + 3);
    free(bytes);
    return *text ? 0 : EIO;
}

static int load_rules_locked(void)
{
    wchar_t path[MAX_PATH], *text; errno_t error; BOOL ok;
    if (!rules_path(path, MAX_PATH)) return RULES_UNREADABLE;
    error = read_rules_file(path, &text);
    if (error == ENOENT) return load_old_rules_locked();
    ok = !error && read_rules_locked(text);
    free(text);
    return ok ? RULES_LOADED : RULES_UNREADABLE;
}

static void write_field(ApiJsonBuffer *b, const char *name, const wchar_t *value)
{
    char *text = api_json_narrow(value, wcslen(value));
    api_json_text(b, name);
    if (text) api_json_quote(b, text); else b->failed = 1;
    free(text);
}

static void write_rule_text(ApiJsonBuffer *b, const NetGateRule *r)
{
    write_field(b, "{\"target\": ", r->target);
    api_json_text(b, r->allow ? ", \"action\": \"allow\"" : ", \"action\": \"block\"");
    if (r->description[0]) write_field(b, ", \"description\": ", r->description);
    write_field(b, ", \"added\": ", r->added);
}

static char *rules_json_locked(const wchar_t *name, const wchar_t *saved)
{
    ApiJsonBuffer b = {0}; char text[64];
    api_json_text(&b, "{\n");
    if (name) { write_field(&b, "  \"name\": ", name); write_field(&b, ",\n  \"saved\": ", saved); api_json_text(&b, ",\n"); }
    api_json_text(&b, "  \"rules\": [");
    for (int i = 0; i < g_rule_count; i++) {
        const NetGateRule *r = &g_rules[i]; BOOL any = FALSE;
        api_json_text(&b, i ? ",\n    " : "\n    ");
        write_rule_text(&b, r);
        sprintf_s(text, 64, ", \"port\": %d, \"protocol\": \"%s\"", netgate_first_port(r->port), r->udp ? "UDP" : "TCP"); api_json_text(&b, text);
        if (port_count(r->port) > 1) { sprintf_s(text, 64, ", \"portTo\": %d", netgate_last_port(r->port)); api_json_text(&b, text); }
        if (r->pc_port) { sprintf_s(text, 64, ", \"pcPort\": %d", r->pc_port); api_json_text(&b, text); }
        if (r->devices[0]) write_field(&b, ", \"devices\": ", r->devices);
        if (r->vm) { sprintf_s(text, 64, ", \"vm\": \"%016llx\"", r->vm); api_json_text(&b, text); }
        for (int k = 0; k < g_replaced_count; k++) if (was_replaced_by(&g_replaced[k], r->vm, r->target, r->port, r->udp)) {
            api_json_text(&b, any ? ",\n      " : ", \"replaced\": [\n      ");
            write_rule_text(&b, &g_replaced[k].rule); api_json_text(&b, "}");
            any = TRUE;
        }
        api_json_text(&b, any ? "\n    ]}" : "}");
    }
    api_json_text(&b, g_rule_count ? "\n  ],\n  \"vms\": [" : "],\n  \"vms\": [");
    for (int i = 0; i < g_vm_mode_count; i++) {
        sprintf_s(text, 64, "%s{\"vm\": \"%016llx\", \"mode\": \"%ls\"}", i ? ",\n    " : "\n    ", g_vm_modes[i].vm, MODE_NAMES[g_vm_modes[i].mode]);
        api_json_text(&b, text);
    }
    api_json_text(&b, g_vm_mode_count ? "\n  ]\n}\n" : "]\n}\n");
    return api_json_finish(&b);
}

static BOOL write_file(const wchar_t *path, const char *text)
{
    wchar_t temp[MAX_PATH]; FILE *f = NULL; BOOL ok;
    if (_snwprintf_s(temp, MAX_PATH, _TRUNCATE, L"%s.tmp", path) < 0 || !net_folder_ready() || _wfopen_s(&f, temp, L"wb") || !f) return FALSE;
    ok = fwrite(text, 1, strlen(text), f) == strlen(text);
    if (fclose(f)) ok = FALSE;
    if (ok && MoveFileExW(temp, path, MOVEFILE_REPLACE_EXISTING)) return TRUE;
    DeleteFileW(temp);
    return FALSE;
}

static BOOL write_rules_locked(void)
{
    wchar_t path[MAX_PATH], temp[MAX_PATH]; char *text; BOOL ok;
    if (!rules_path(path, MAX_PATH)) return FALSE;
    text = rules_json_locked(NULL, NULL);
    ok = text && write_file(path, text);
    free(text);
    if (!ok) return FALSE;
    if (net_folder_file(OLD_RULES, path, MAX_PATH) && net_folder_file(OLD_RULES L".bak", temp, MAX_PATH)) MoveFileExW(path, temp, MOVEFILE_REPLACE_EXISTING);
    return TRUE;
}

static BOOL save_rules_locked(void)
{
    const BOOL failed_before = g_save_failed;
    drop_orphaned_replaced_locked();
    if (g_rules_unread) return FALSE;
    g_save_failed = !write_rules_locked();
    if (g_save_failed != failed_before) {
        ui_log(g_save_failed ? L"Network: couldn't save the rules." : L"Network: rules are saving again.");
        g_beat = TRUE; WakeConditionVariable(&g_wake);
    }
    return !g_save_failed;
}

static void remove_rule_locked(NetGateRule *r)
{
    memmove(r, r + 1, (g_rules + --g_rule_count - r) * sizeof(*r));
}

typedef struct { BOOL taken; int mode, rule_count, replaced_count, answer_count, vm_mode_count; NetGateRule *rules; NetGateReplaced *replaced; Answer *answers; VmMode *vm_modes; } State;
typedef struct { NetGateChange change; int group; State state; } Step;
#define MAX_STEPS 50
static Step g_undo[MAX_STEPS], g_redo[MAX_STEPS]; static int g_undo_count, g_redo_count, g_step_id;
static State g_before; static wchar_t g_restored[NETGATE_COPY_NAME];

static void free_state(State *s)
{
    free(s->rules); free(s->replaced); free(s->answers); free(s->vm_modes);
    ZeroMemory(s, sizeof(*s));
}

static void *copy_items(const void *from, int count, size_t size)
{
    void *to = malloc(count * size + 1);
    if (to) memcpy(to, from, count * size);
    return to;
}

static BOOL take_state_locked(State *s)
{
    State now = { TRUE, g_mode, g_rule_count, g_replaced_count, g_answer_count, g_vm_mode_count };
    now.rules = copy_items(g_rules, g_rule_count, sizeof(*g_rules)); now.replaced = copy_items(g_replaced, g_replaced_count, sizeof(*g_replaced));
    now.answers = copy_items(g_answers, g_answer_count, sizeof(*g_answers)); now.vm_modes = copy_items(g_vm_modes, g_vm_mode_count, sizeof(*g_vm_modes));
    if (!now.rules || !now.replaced || !now.answers || !now.vm_modes) { free_state(&now); return FALSE; }
    *s = now;
    return TRUE;
}

static void clear_redo_locked(void) { while (g_redo_count) free_state(&g_redo[--g_redo_count].state); }

static void forget_steps_locked(void)
{
    while (g_undo_count) free_state(&g_undo[--g_undo_count].state);
    clear_redo_locked();
    free_state(&g_before);
}

static const NetGateRule *rule_in(const State *s, const NetGateRule *like, BOOL any_vm)
{
    for (int i = 0; i < s->rule_count; i++) if ((any_vm || s->rules[i].vm == like->vm) && s->rules[i].port == like->port && s->rules[i].udp == like->udp && !wcscmp(s->rules[i].target, like->target)) return &s->rules[i];
    return NULL;
}

static BOOL combined_in(const State *s, const NetGateRule *like)
{
    for (int i = 0; i < s->replaced_count; i++) if (s->replaced[i].rule.vm == like->vm && s->replaced[i].rule.port == like->port && s->replaced[i].rule.udp == like->udp && !wcscmp(s->replaced[i].rule.target, like->target)) return TRUE;
    return FALSE;
}

static int mode_in(const State *s, UINT64 vm)
{
    for (int i = 0; i < s->vm_mode_count; i++) if (s->vm_modes[i].vm == vm) return s->vm_modes[i].mode;
    return NETGATE_DEFAULT;
}

static const NetGateAnswer *answer_in(const State *s, const NetGateAnswer *like)
{
    for (int i = 0; i < s->answer_count; i++) {
        const NetGateAnswer *a = &s->answers[i].view;
        if (a->vm == like->vm && a->port == like->port && a->udp == like->udp && !wcscmp(a->title, like->title)) return a;
    }
    return NULL;
}

static void note_change(NetGateChange *c, int *count, int kind, UINT64 vm, const wchar_t *target, int mode)
{
    if ((*count)++) return;
    c->kind = kind; c->vm = vm; c->mode = mode; wcscpy_s(c->target, ARRAYSIZE(c->target), target);
}

static BOOL describe_change(const State *was, const State *now, NetGateChange *c)
{
    int n = 0;
    for (int i = 0; i < now->rule_count; i++) {
        const NetGateRule *r = &now->rules[i], *old = rule_in(was, r, FALSE);
        if (!old || old->allow != r->allow || old->pc_port != r->pc_port || wcscmp(old->devices, r->devices)) note_change(c, &n, CHANGE_RULE, r->vm, r->target, r->allow ? NETGATE_ALLOW_ALL : NETGATE_BLOCK);
        else if (wcscmp(old->description, r->description)) note_change(c, &n, CHANGE_DESCRIPTION, r->vm, r->target, 0);
    }
    for (int i = 0; i < was->rule_count; i++) {
        const NetGateRule *r = &was->rules[i], *moved;
        if (rule_in(now, r, FALSE) || combined_in(now, r)) continue;
        moved = rule_in(now, r, TRUE);
        if (!moved || rule_in(was, moved, FALSE)) note_change(c, &n, CHANGE_RULE_REMOVED, r->vm, r->target, 0);
    }
    if (was->mode != now->mode) note_change(c, &n, CHANGE_MODE, 0, L"", now->mode);
    for (int i = 0; i < now->vm_mode_count; i++) if (mode_in(was, now->vm_modes[i].vm) != now->vm_modes[i].mode) note_change(c, &n, CHANGE_MODE, now->vm_modes[i].vm, L"", now->vm_modes[i].mode);
    for (int i = 0; i < was->vm_mode_count; i++) if (mode_in(now, was->vm_modes[i].vm) == NETGATE_DEFAULT) note_change(c, &n, CHANGE_MODE, was->vm_modes[i].vm, L"", NETGATE_DEFAULT);
    if (!n) {
        for (int i = 0; i < now->answer_count; i++) {
            const NetGateAnswer *a = &now->answers[i].view, *old = answer_in(was, a);
            if (!old || old->allow != a->allow) note_change(c, &n, CHANGE_ANSWER, a->vm, a->title, a->allow ? NETGATE_ALLOW_ALL : NETGATE_BLOCK);
        }
        for (int i = 0; i < was->answer_count; i++) if (!answer_in(now, &was->answers[i].view)) note_change(c, &n, CHANGE_ANSWER, was->answers[i].view.vm, was->answers[i].view.title, NETGATE_DEFAULT);
    }
    c->more = n - 1;
    return n > 0;
}

static void drop_covered_requests_locked(void)
{
    for (int i = 0; i < g_waiting_count; ) {
        const Waiting *w = &g_waiting[i]; const NetGateRequest *q = &w->view; Answer *a = find_answer(q->vm, q->title, q->port, q->udp); BOOL covered = a != NULL;
        for (int k = 0; a && k < w->ip_count; k++) add_answer_ip(a, w->ips[k]);
        for (int k = 0; k < g_rule_count && !covered; k++) covered = rule_matches(&g_rules[k], q->has_site ? q->title : NULL, q->address, q->port, q->udp) && rule_covers_locked(&g_rules[k], q->vm);
        if (covered) memmove(&g_waiting[i], &g_waiting[i + 1], (--g_waiting_count - i) * sizeof(*g_waiting)); else i++;
    }
}

static void use_changed_rules_locked(void)
{
    save_rules_locked();
    drop_covered_requests_locked();
    rebuild_locked();
    drop_unasked_locked();
}

static void restore_state_locked(const State *s)
{
    for (int i = 0; i < s->answer_count; i++) {
        const Answer *now = find_answer(s->answers[i].view.vm, s->answers[i].view.title, s->answers[i].view.port, s->answers[i].view.udp);
        if (now && now->view.allow == s->answers[i].view.allow) for (int k = 0; k < now->ip_count; k++) add_answer_ip(&s->answers[i], now->ips[k]);
    }
    memcpy(g_rules, s->rules, s->rule_count * sizeof(*g_rules)); g_rule_count = s->rule_count;
    memcpy(g_replaced, s->replaced, s->replaced_count * sizeof(*g_replaced)); g_replaced_count = s->replaced_count;
    memcpy(g_answers, s->answers, s->answer_count * sizeof(*g_answers)); g_answer_count = s->answer_count;
    memcpy(g_vm_modes, s->vm_modes, s->vm_mode_count * sizeof(*g_vm_modes)); g_vm_mode_count = s->vm_mode_count;
    g_mode = s->mode;
    use_changed_rules_locked();
}

ASB_API void netgate_step_begin(void)
{
    AcquireSRWLockExclusive(&g_lock);
    free_state(&g_before); g_restored[0] = 0;
    take_state_locked(&g_before);
    ReleaseSRWLockExclusive(&g_lock);
}

ASB_API void netgate_step_end(int group)
{
    State now = {0}; Step step = {0}, *last; BOOL recorded = FALSE;
    AcquireSRWLockExclusive(&g_lock);
    if (g_before.taken && take_state_locked(&now)) {
        last = g_undo_count && group && g_undo[g_undo_count - 1].group == group && !g_redo_count ? &g_undo[g_undo_count - 1] : NULL;
        if (describe_change(&g_before, &now, &step.change)) {
            recorded = TRUE;
            clear_redo_locked();
            if (last) {
                step.change.id = last->change.id;
                if (describe_change(&last->state, &now, &step.change)) last->change = step.change;
                else free_state(&g_undo[--g_undo_count].state);
            } else {
                if (g_undo_count == MAX_STEPS) { free_state(&g_undo[0].state); memmove(g_undo, g_undo + 1, --g_undo_count * sizeof(*g_undo)); }
                if (g_restored[0]) { step.change.kind = CHANGE_COPY; step.change.more = 0; wcscpy_s(step.change.target, ARRAYSIZE(step.change.target), g_restored); }
                step.change.id = ++g_step_id; step.group = group; step.state = g_before; ZeroMemory(&g_before, sizeof(g_before));
                g_undo[g_undo_count++] = step;
            }
        }
        free_state(&now);
    } else if (g_before.taken) forget_steps_locked();
    free_state(&g_before);
    ReleaseSRWLockExclusive(&g_lock);
    if (recorded) changed();
}

ASB_API BOOL netgate_undo(BOOL redo)
{
    Step *from = redo ? g_redo : g_undo, *to = redo ? g_undo : g_redo; int *from_count = redo ? &g_redo_count : &g_undo_count, *to_count = redo ? &g_undo_count : &g_redo_count; State now; BOOL ok = FALSE;
    AcquireSRWLockExclusive(&g_lock);
    if (*from_count && *to_count < MAX_STEPS && take_state_locked(&now)) {
        Step step = from[--*from_count];
        ZeroMemory(&from[*from_count], sizeof(*from));
        restore_state_locked(&step.state);
        free_state(&step.state);
        step.state = now; step.group = 0;
        to[(*to_count)++] = step;
        ok = TRUE;
    }
    ReleaseSRWLockExclusive(&g_lock);
    if (ok) changed();
    return ok;
}

ASB_API void netgate_get_steps(NetGateChange *undo, NetGateChange *redo)
{
    ZeroMemory(undo, sizeof(*undo)); ZeroMemory(redo, sizeof(*redo));
    AcquireSRWLockShared(&g_lock);
    if (g_undo_count) *undo = g_undo[g_undo_count - 1].change;
    if (g_redo_count) *redo = g_redo[g_redo_count - 1].change;
    ReleaseSRWLockShared(&g_lock);
}

#define COPY_PREFIX L"saved-rules-"
static NetGateCopy g_copies[NETGATE_MAX_COPIES]; static int g_copy_count;

static BOOL copy_path(const wchar_t *id, wchar_t *out)
{
    wchar_t file[64];
    swprintf_s(file, ARRAYSIZE(file), COPY_PREFIX L"%s.json", id);
    return net_folder_file(file, out, MAX_PATH);
}

static BOOL read_copy_info(const wchar_t *path, NetGateCopy *c)
{
    wchar_t *text = NULL, name[256]; ApiJson json; ApiJsonToken *t = NULL; int rules, capacity; BOOL ok = FALSE;
    if (!read_rules_file(path, &text) && (t = malloc((capacity = (int)wcslen(text) + 1) * sizeof(*t))) != NULL && api_json_parse(&json, text, t, capacity) &&
        api_json_string(&json, api_json_field(&json, 0, L"name"), name, ARRAYSIZE(name)) && (rules = api_json_field(&json, 0, L"rules")) >= 0 && t[rules].type == API_JSON_ARRAY) {
        clean_text(name, c->name, ARRAYSIZE(c->name));
        if (!api_json_string(&json, api_json_field(&json, 0, L"saved"), c->saved, ARRAYSIZE(c->saved))) c->saved[0] = 0;
        c->rules = 0;
        for (int i = rules + 1; i < t[rules].next; i = t[i].next) c->rules++;
        ok = c->name[0] != 0;
    }
    free(t); free(text);
    return ok;
}

static void list_copies_locked(void)
{
    wchar_t pattern[MAX_PATH], path[MAX_PATH]; WIN32_FIND_DATAW found; HANDLE h; const size_t before = wcslen(COPY_PREFIX);
    g_copy_count = 0;
    if (!net_folder_ready() || !copy_path(L"*", pattern) || (h = FindFirstFileW(pattern, &found)) == INVALID_HANDLE_VALUE) return;
    do {
        NetGateCopy c = {0}; size_t n = wcslen(found.cFileName); int at = 0;
        if (found.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) || n < before + 6 || n - before - 5 >= ARRAYSIZE(c.id)) continue;
        wcsncpy_s(c.id, ARRAYSIZE(c.id), found.cFileName + before, n - before - 5);
        if (wcsspn(c.id, L"0123456789-") != wcslen(c.id) || !copy_path(c.id, path) || !read_copy_info(path, &c)) continue;
        while (at < g_copy_count && wcscmp(g_copies[at].id, c.id) > 0) at++;
        if (at == NETGATE_MAX_COPIES) continue;
        if (g_copy_count == NETGATE_MAX_COPIES) g_copy_count--;
        memmove(&g_copies[at + 1], &g_copies[at], (g_copy_count++ - at) * sizeof(*g_copies));
        g_copies[at] = c;
    } while (FindNextFileW(h, &found));
    FindClose(h);
}

static const NetGateCopy *find_copy_locked(const wchar_t *id)
{
    for (int i = 0; i < g_copy_count; i++) if (!wcscmp(g_copies[i].id, id)) return &g_copies[i];
    return NULL;
}

static void move_copies_locked(const wchar_t *was)
{
    wchar_t to[MAX_PATH], from[MAX_PATH]; int left = 0;
    for (int i = 0; i < g_copy_count; i++) {
        if (!copy_path(g_copies[i].id, to) || _snwprintf_s(from, MAX_PATH, _TRUNCATE, L"%s\\" COPY_PREFIX L"%s.json", was, g_copies[i].id) < 0 || !_wcsicmp(from, to)) continue;
        if (CopyFileW(from, to, TRUE)) DeleteFileW(from); else left++;
    }
    if (left) ui_log(L"Network: couldn't move %d saved copies out of %s.", left, was);
    list_copies_locked();
}

ASB_API int netgate_get_copies(NetGateCopy *out, int capacity)
{
    int n;
    AcquireSRWLockShared(&g_lock);
    n = min(capacity, g_copy_count);
    memcpy(out, g_copies, n * sizeof(*out));
    ReleaseSRWLockShared(&g_lock);
    return n;
}

ASB_API BOOL netgate_save_copy(const wchar_t *name, wchar_t *problem, size_t cap)
{
    wchar_t text[NETGATE_COPY_NAME], saved[20], id[24], path[MAX_PATH]; SYSTEMTIME t; char *json; BOOL ok = FALSE;
    problem[0] = 0;
    clean_text(name, text, ARRAYSIZE(text));
    if (!text[0]) { wcscpy_s(problem, cap, L"Enter a name."); return FALSE; }
    GetLocalTime(&t);
    swprintf_s(saved, ARRAYSIZE(saved), L"%04d-%02d-%02d %02d:%02d", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute);
    AcquireSRWLockExclusive(&g_lock);
    if (g_rules_unread) wcscpy_s(problem, cap, L"Your rules aren't loaded.");
    else if (g_copy_count == NETGATE_MAX_COPIES) swprintf_s(problem, cap, L"You can only keep %d copies.", NETGATE_MAX_COPIES);
    else {
        json = rules_json_locked(text, saved);
        for (int n = 0; json && n < 100 && !ok; n++) {
            swprintf_s(id, ARRAYSIZE(id), L"%04d%02d%02d-%02d%02d%02d-%02d", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, n);
            if (copy_path(id, path) && GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) { ok = write_file(path, json); break; }
        }
        free(json);
        if (!ok) wcscpy_s(problem, cap, L"Couldn't save the copy.");
        list_copies_locked();
    }
    ReleaseSRWLockExclusive(&g_lock);
    changed();
    return ok;
}

ASB_API BOOL netgate_restore_copy(const wchar_t *id, BOOL (*vm_exists)(UINT64 vm), wchar_t *problem, size_t cap)
{
    wchar_t path[MAX_PATH], *text = NULL, name[NETGATE_COPY_NAME] = L""; const NetGateCopy *copy; BOOL ok = FALSE;
    problem[0] = 0;
    AcquireSRWLockExclusive(&g_lock);
    copy = find_copy_locked(id);
    if (copy && net_folder_ready() && copy_path(copy->id, path) && !read_rules_file(path, &text) && read_rules_locked(text)) {
        wcscpy_s(name, ARRAYSIZE(name), copy->name); wcscpy_s(g_restored, ARRAYSIZE(g_restored), name);
        for (int i = 0; i < g_rule_count; ) if (g_rules[i].vm && !vm_exists(g_rules[i].vm)) remove_rule_locked(&g_rules[i]); else i++;
        for (int i = g_vm_mode_count - 1; i >= 0; i--) if (!vm_exists(g_vm_modes[i].vm)) set_vm_mode_locked(g_vm_modes[i].vm, NETGATE_DEFAULT);
        for (int i = 0; i < g_answer_count; ) {
            const NetGateAnswer *a = &g_answers[i].view; BOOL covered = FALSE;
            for (int k = 0; k < g_rule_count && !covered; k++) covered = rule_matches(&g_rules[k], a->title, NULL, a->port, a->udp) && rule_covers_locked(&g_rules[k], a->vm);
            if (covered) remove_answer_locked(&g_answers[i]); else i++;
        }
        use_changed_rules_locked();
        ok = TRUE;
    } else { wcscpy_s(problem, cap, L"Couldn't read that copy."); list_copies_locked(); }
    free(text);
    ReleaseSRWLockExclusive(&g_lock);
    if (ok) ui_log(L"Network: restored \"%s\".", name);
    changed();
    return ok;
}

ASB_API BOOL netgate_delete_copy(const wchar_t *id, wchar_t *problem, size_t cap)
{
    wchar_t path[MAX_PATH]; BOOL ok;
    problem[0] = 0;
    AcquireSRWLockExclusive(&g_lock);
    ok = find_copy_locked(id) && net_folder_ready() && copy_path(id, path) && DeleteFileW(path);
    if (!ok) wcscpy_s(problem, cap, L"Couldn't delete that copy.");
    list_copies_locked();
    ReleaseSRWLockExclusive(&g_lock);
    changed();
    return ok;
}

static IWbemServices *g_wmi;

static HRESULT wmi_open(void)
{
    IWbemLocator *loc = NULL; BSTR ns; HRESULT hr;
    if (g_wmi) return S_OK;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    if (FAILED(hr)) return hr;
    ns = SysAllocString(L"root\\StandardCimv2");
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, WBEM_FLAG_CONNECT_USE_MAX_WAIT, NULL, NULL, &g_wmi);
    SysFreeString(ns);
    IWbemLocator_Release(loc);
    if (SUCCEEDED(hr))
        hr = CoSetProxyBlanket((IUnknown *)g_wmi, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);
    if (FAILED(hr) && g_wmi) { IWbemServices_Release(g_wmi); g_wmi = NULL; }
    return hr;
}

static void wmi_close(void) { if (g_wmi) { IWbemServices_Release(g_wmi); g_wmi = NULL; } }

static HRESULT put_string(IWbemClassObject *o, const wchar_t *name, const wchar_t *value)
{
    VARIANT v; HRESULT hr;
    V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(value);
    hr = IWbemClassObject_Put(o, name, 0, &v, 0);
    VariantClear(&v);
    return hr;
}

static HRESULT put_int(IWbemClassObject *o, const wchar_t *name, int value)
{
    VARIANT v; V_VT(&v) = VT_I4; V_I4(&v) = value;
    return IWbemClassObject_Put(o, name, 0, &v, 0);
}

static HRESULT put_list(IWbemClassObject *o, const wchar_t *name, const wchar_t *const *items, int n)
{
    VARIANT v; HRESULT hr = S_OK;
    V_VT(&v) = VT_ARRAY | VT_BSTR; V_ARRAY(&v) = SafeArrayCreateVector(VT_BSTR, 0, n);
    if (!V_ARRAY(&v)) return E_OUTOFMEMORY;
    for (LONG i = 0; i < n && SUCCEEDED(hr); i++) { BSTR s = SysAllocString(items[i]); hr = SafeArrayPutElement(V_ARRAY(&v), &i, s); SysFreeString(s); }
    if (SUCCEEDED(hr)) hr = IWbemClassObject_Put(o, name, 0, &v, 0);
    VariantClear(&v);
    return hr;
}

static BOOL get_text(IWbemClassObject *o, const wchar_t *name, wchar_t *out, size_t cap)
{
    VARIANT v; BOOL ok = FALSE; VariantInit(&v); out[0] = 0;
    if (SUCCEEDED(IWbemClassObject_Get(o, name, 0, &v, NULL, NULL)) && V_VT(&v) == VT_BSTR && V_BSTR(&v)) ok = wcsncpy_s(out, cap, V_BSTR(&v), _TRUNCATE) == 0;
    VariantClear(&v);
    return ok;
}

static int get_int(IWbemClassObject *o, const wchar_t *name)
{
    VARIANT v; int n = -1; VariantInit(&v);
    if (SUCCEEDED(IWbemClassObject_Get(o, name, 0, &v, NULL, NULL)) && V_VT(&v) == VT_I4) n = V_I4(&v);
    VariantClear(&v);
    return n;
}

static HRESULT new_instance(const wchar_t *cls, IWbemClassObject **out)
{
    IWbemClassObject *c = NULL; BSTR name = SysAllocString(cls);
    HRESULT hr = IWbemServices_GetObject(g_wmi, name, 0, NULL, &c, NULL);
    SysFreeString(name);
    if (SUCCEEDED(hr)) { hr = IWbemClassObject_SpawnInstance(c, 0, out); IWbemClassObject_Release(c); }
    return hr;
}

typedef HRESULT (*EachFn)(IWbemClassObject *o, void *context);
static HRESULT for_each(const wchar_t *cls, EachFn each, void *context)
{
    IEnumWbemClassObject *en = NULL; IWbemClassObject *o; ULONG got; HRESULT hr; BSTR name = SysAllocString(cls);
    hr = IWbemServices_CreateInstanceEnum(g_wmi, name, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
    SysFreeString(name);
    if (FAILED(hr)) return hr;
    CoSetProxyBlanket((IUnknown *)en, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);
    for (;;) {
        hr = IEnumWbemClassObject_Next(en, 15000, 1, &o, &got);
        if (hr == WBEM_S_TIMEDOUT) { hr = HRESULT_FROM_WIN32(ERROR_TIMEOUT); break; }
        if (FAILED(hr) || !got) break;
        hr = each(o, context);
        IWbemClassObject_Release(o);
        if (FAILED(hr)) break;
    }
    IEnumWbemClassObject_Release(en);
    return FAILED(hr) ? hr : S_OK;
}

typedef struct { const wchar_t *prefix; wchar_t (*paths)[512]; int count, cap; } Paths;
static HRESULT collect_rule(IWbemClassObject *o, void *context)
{
    Paths *p = context; wchar_t id[256];
    if (!get_text(o, L"InstanceID", id, 256) || _wcsnicmp(id, p->prefix, wcslen(p->prefix))) return S_OK;
    if (p->count == p->cap) {
        int cap = p->cap ? p->cap * 2 : 32; void *grown = realloc(p->paths, cap * sizeof(*p->paths));
        if (!grown) return E_OUTOFMEMORY;
        p->paths = grown; p->cap = cap;
    }
    if (get_text(o, L"__RELPATH", p->paths[p->count], 512)) p->count++;
    return S_OK;
}

static BOOL has_applied(int seq)
{
    BOOL found = FALSE;
    AcquireSRWLockShared(&g_lock);
    for (int i = 0; i < g_applied_count && !found; i++) found = g_applied[i].seq == seq;
    ReleaseSRWLockShared(&g_lock);
    return found;
}

static HRESULT collect_stale(IWbemClassObject *o, void *context)
{
    wchar_t id[256]; const wchar_t *name = id + ARRAYSIZE(RULE_PREFIX L"00") - 1;
    if (!get_text(o, L"InstanceID", id, 256) || wcsncmp(id, RULE_PREFIX, ARRAYSIZE(RULE_PREFIX) - 1) || wcslen(id) < ARRAYSIZE(RULE_PREFIX L"00-Rule-")) return S_OK;
    if ((wcsncmp(name, L"-Rule-", 6) && wcsncmp(name, L"-Open-", 6)) || has_applied(_wtoi(name + 6))) return S_OK;
    return collect_rule(o, context);
}

static HRESULT fw_delete(const wchar_t *prefix, EachFn collect)
{
    Paths p = { prefix }; HRESULT hr = for_each(L"MSFT_NetFirewallHyperVRule", collect, &p);
    for (int i = 0; i < p.count && SUCCEEDED(hr); i++) {
        BSTR path = SysAllocString(p.paths[i]);
        hr = IWbemServices_DeleteInstance(g_wmi, path, 0, NULL, NULL);
        SysFreeString(path);
        if (hr == WBEM_E_NOT_FOUND) hr = S_OK;
    }
    free(p.paths);
    return hr;
}

static HRESULT fw_clear(const wchar_t *prefix) { return fw_delete(prefix, collect_rule); }

static void creator_id(int slot, wchar_t out[37]) { swprintf_s(out, 37, NETGATE_CREATOR_PREFIX L"%02x", slot + 1); }
static void creator_text(int slot, wchar_t out[39]) { wchar_t id[37]; creator_id(slot, id); swprintf_s(out, 39, L"{%s}", id); }

static int creator_slot(const wchar_t *id)
{
    static const wchar_t ours[] = L"{" NETGATE_CREATOR_PREFIX;
    int n = _wcsnicmp(id, ours, ARRAYSIZE(ours) - 1) ? 0 : (int)wcstoul(id + ARRAYSIZE(ours) - 1, NULL, 16);
    return n >= 1 && n <= MAX_SLOTS ? n - 1 : -1;
}

static HRESULT fw_clear_slot(int slot, const wchar_t *name)
{
    wchar_t prefix[64]; swprintf_s(prefix, 64, RULE_PREFIX L"%02d-%s", slot, name);
    return fw_clear(prefix);
}

static HRESULT fw_add(int slot, const wchar_t *name, BOOL inbound, BOOL allow, const wchar_t *const *addresses, int address_count,
                      const wchar_t *proto, const wchar_t *port)
{
    IWbemClassObject *o = NULL; wchar_t id[64], creator[39]; HRESULT hr = new_instance(L"MSFT_NetFirewallHyperVRule", &o);
    if (FAILED(hr)) return hr;
    swprintf_s(id, 64, RULE_PREFIX L"%02d-%s", slot, name); creator_text(slot, creator);
    if (SUCCEEDED(hr)) hr = put_string(o, L"InstanceID", id);
    if (SUCCEEDED(hr)) hr = put_string(o, L"ElementName", id);
    if (SUCCEEDED(hr)) hr = put_string(o, L"VMCreatorId", creator);
    if (SUCCEEDED(hr)) hr = put_int(o, L"Direction", inbound ? 1 : 2);
    if (SUCCEEDED(hr)) hr = put_int(o, L"Action", allow ? 2 : 4);
    if (SUCCEEDED(hr)) hr = put_int(o, L"Enabled", 1);
    if (SUCCEEDED(hr) && address_count) hr = put_list(o, L"RemoteAddresses", addresses, address_count);
    if (SUCCEEDED(hr) && proto) hr = put_string(o, L"Protocol", proto);
    if (SUCCEEDED(hr) && port) hr = put_list(o, inbound ? L"LocalPorts" : L"RemotePorts", &port, 1);
    if (SUCCEEDED(hr)) hr = IWbemServices_PutInstance(g_wmi, o, WBEM_FLAG_CREATE_ONLY, NULL, NULL);
    IWbemClassObject_Release(o);
    return hr;
}

typedef struct { UINT32 want, creators, settings, blocked; int base_rules, ports; BOOL write; } Seen;

static HRESULT see_creator(IWbemClassObject *o, void *context)
{
    wchar_t id[64]; int slot = get_text(o, L"VMCreatorId", id, 64) ? creator_slot(id) : -1;
    if (slot >= 0) ((Seen *)context)->creators |= 1u << slot;
    return S_OK;
}

static HRESULT write_setting(IWbemClassObject *o, LONG flags)
{
    HRESULT hr = put_int(o, L"Enabled", 1);
    if (SUCCEEDED(hr)) hr = put_int(o, L"DefaultInboundAction", 4);
    if (SUCCEEDED(hr)) hr = put_int(o, L"DefaultOutboundAction", 4);
    if (SUCCEEDED(hr)) hr = put_int(o, L"LoopbackEnabled", 0);
    if (SUCCEEDED(hr)) hr = put_int(o, L"AllowHostPolicyMerge", 0);
    return SUCCEEDED(hr) ? IWbemServices_PutInstance(g_wmi, o, flags, NULL, NULL) : hr;
}

static HRESULT see_setting(IWbemClassObject *o, void *context)
{
    Seen *s = context; wchar_t id[64]; int slot = get_text(o, L"Name", id, 64) ? creator_slot(id) : -1;
    if (slot < 0 || !(s->want & 1u << slot)) return S_OK;
    s->settings |= 1u << slot;
    if (s->write) return write_setting(o, WBEM_FLAG_UPDATE_ONLY);
    if (get_int(o, L"Enabled") == 1 && get_int(o, L"DefaultInboundAction") == 4 &&
        get_int(o, L"DefaultOutboundAction") == 4 && get_int(o, L"AllowHostPolicyMerge") == 0) s->blocked |= 1u << slot;
    return S_OK;
}

static HRESULT see_rule(IWbemClassObject *o, void *context)
{
    Seen *s = context; wchar_t id[256]; const size_t n = wcslen(RULE_PREFIX);
    if (get_text(o, L"InstanceID", id, 256) && !wcsncmp(id, RULE_PREFIX, n) && !wcsncmp(id + n + 2, L"-Base-", 6)) {
        int slot = _wtoi(id + n);
        if (slot >= 0 && slot < MAX_SLOTS && s->want & 1u << slot && get_int(o, L"Enabled") == 1) s->base_rules++;
    }
    return S_OK;
}

static HRESULT see_port(IWbemClassObject *o, void *context)
{
    wchar_t id[64]; if (get_text(o, L"VMCreatorId", id, 64) && creator_slot(id) >= 0) ((Seen *)context)->ports++;
    return S_OK;
}

static HRESULT register_creator(const wchar_t *creator)
{
    IWbemClassObject *cls = NULL, *sig = NULL, *in = NULL, *out = NULL; HRESULT hr;
    BSTR name = SysAllocString(L"MSFT_NetFirewallHyperVVMCreator"), method = SysAllocString(L"RegisterHyperVVMCreator");
    hr = IWbemServices_GetObject(g_wmi, name, 0, NULL, &cls, NULL);
    if (SUCCEEDED(hr)) hr = IWbemClassObject_GetMethod(cls, method, 0, &sig, NULL);
    if (SUCCEEDED(hr)) hr = sig ? IWbemClassObject_SpawnInstance(sig, 0, &in) : E_UNEXPECTED;
    if (SUCCEEDED(hr)) hr = put_string(in, L"VMCreatorId", creator);
    if (SUCCEEDED(hr)) hr = put_string(in, L"FriendlyName", L"App Sandbox");
    if (SUCCEEDED(hr)) hr = IWbemServices_ExecMethod(g_wmi, name, method, 0, NULL, in, &out, NULL);
    if (out) IWbemClassObject_Release(out);
    if (in) IWbemClassObject_Release(in);
    if (sig) IWbemClassObject_Release(sig);
    if (cls) IWbemClassObject_Release(cls);
    SysFreeString(name); SysFreeString(method);
    return hr;
}

static void range_text(UINT32 lo, UINT32 hi, wchar_t out[32])
{
    wchar_t from[16], to[16];
    ip_text(lo, from); ip_text(hi, to);
    swprintf_s(out, 32, L"%s-%s", from, to);
}

static HRESULT fw_add_for_gateway(int slot, const wchar_t *what, BOOL in, BOOL allow, const wchar_t *protocol, const wchar_t *ports)
{
    wchar_t address[16]; const wchar_t *list = address;
    ip_text(vm_gateway(), address);
    return fw_add(slot, what, in, allow, &list, 1, protocol, ports);
}

static HRESULT fw_allow_internet(int slot)
{
    wchar_t text[ARRAYSIZE(LOCAL_NETS)][32]; const wchar_t *list[ARRAYSIZE(text)]; int n = 0;
    for (int i = 1; i < ARRAYSIZE(LOCAL_NETS); i++) {
        if (LOCAL_NETS[i - 1].hi + 1 >= LOCAL_NETS[i].lo) continue;
        range_text(LOCAL_NETS[i - 1].hi + 1, LOCAL_NETS[i].lo - 1, text[n]); list[n] = text[n]; n++;
    }
    return fw_add(slot, L"AllowAll", FALSE, TRUE, list, n, NULL, NULL);
}

static int compare_ips(const void *a, const void *b)
{
    const UINT32 x = *(const UINT32 *)a, y = *(const UINT32 *)b;
    return (x > y) - (x < y);
}

static HRESULT add_local_block(int slot, const UINT32 *home, int home_count)
{
    static wchar_t text[ARRAYSIZE(LOCAL_NETS) + NETGATE_MAX_RULES + 1][32]; static const wchar_t *list[ARRAYSIZE(text)];
    static UINT32 open[NETGATE_MAX_RULES + 1]; int n = 0, open_count = 0;
    while (open_count < home_count) { open[open_count] = home[open_count]; open_count++; }
    open[open_count++] = vm_gateway();
    qsort(open, open_count, sizeof(*open), compare_ips);
    for (int i = 0; i < ARRAYSIZE(LOCAL_NETS); i++) {
        UINT32 lo = LOCAL_NETS[i].lo; const UINT32 hi = LOCAL_NETS[i].hi;
        for (int k = 0; k <= open_count; k++) {
            const BOOL last = k == open_count;
            if (!last && (open[k] < lo || open[k] > hi)) continue;
            if (last ? lo <= hi : lo < open[k]) { range_text(lo, last ? hi : open[k] - 1, text[n]); list[n] = text[n]; n++; }
            if (!last) lo = open[k] + 1;
        }
    }
    return fw_add(slot, L"Base-Local", FALSE, FALSE, list, n, NULL, NULL);
}

typedef enum { CLEAR_THESE_SLOTS, CLEAR_ALL_OUR_RULES } ClearScope;

static HRESULT fw_lock(UINT32 slots, ClearScope clear)
{
    Seen s = { slots }; wchar_t port[8], creator[39]; HRESULT hr = wmi_open();
    if (SUCCEEDED(hr)) hr = for_each(L"MSFT_NetFirewallHyperVVMCreator", see_creator, &s);
    for (int i = 0; i < MAX_SLOTS && SUCCEEDED(hr); i++) if (slots & ~s.creators & 1u << i) { creator_text(i, creator); hr = register_creator(creator); }
    s.write = TRUE;
    if (SUCCEEDED(hr)) hr = for_each(L"MSFT_NetFirewallHyperVVMSetting", see_setting, &s);
    for (int i = 0; i < MAX_SLOTS && SUCCEEDED(hr); i++) if (slots & ~s.settings & 1u << i) {
        IWbemClassObject *o = NULL; creator_text(i, creator); hr = new_instance(L"MSFT_NetFirewallHyperVVMSetting", &o);
        if (SUCCEEDED(hr)) hr = put_string(o, L"Name", creator);
        if (SUCCEEDED(hr)) hr = write_setting(o, WBEM_FLAG_CREATE_ONLY);
        if (o) IWbemClassObject_Release(o);
    }
    if (SUCCEEDED(hr) && clear == CLEAR_ALL_OUR_RULES) hr = fw_clear(OLD_PREFIX);
    if (SUCCEEDED(hr) && clear == CLEAR_ALL_OUR_RULES) hr = fw_clear(RULE_PREFIX);
    swprintf_s(port, 8, L"%d", HELPER_PORT);
    for (int i = 0; i < MAX_SLOTS && SUCCEEDED(hr); i++) if (slots & 1u << i) {
        if (clear == CLEAR_THESE_SLOTS) hr = fw_clear_slot(i, L"");
        if (SUCCEEDED(hr)) { g_home_open[i].count = 0; hr = add_local_block(i, NULL, 0); }
        if (SUCCEEDED(hr)) hr = fw_add_for_gateway(i, L"Base-Dns", FALSE, TRUE, L"UDP", L"53");
        if (SUCCEEDED(hr)) hr = fw_add_for_gateway(i, L"Base-Helper", TRUE, TRUE, L"TCP", port);
    }
    return hr;
}

static HRESULT fw_check(UINT32 slots, int *ports)
{
    Seen s = { slots }; HRESULT hr = wmi_open();
    if (SUCCEEDED(hr)) hr = for_each(L"MSFT_NetFirewallHyperVVMSetting", see_setting, &s);
    if (SUCCEEDED(hr)) hr = for_each(L"MSFT_NetFirewallHyperVRule", see_rule, &s);
    if (SUCCEEDED(hr)) hr = for_each(L"MSFT_NetFirewallHyperVPort", see_port, &s);
    if (FAILED(hr)) return hr;
    *ports = s.ports;
    return s.blocked == slots && s.base_rules == 3 * (int)__popcnt(slots) ? S_OK : S_FALSE;
}

DEFINE_GUID(SHIELD_PROVIDER, 0x6b1d0c51,0x3a0e,0x4f6e,0x9b,0x51,0x47,0x4b,0x57,0x46,0x50,0x01);
DEFINE_SHIELD_SUBLAYER;
#define SHIELD_FILTERS 16

static GUID shield_key(int i)
{
    GUID g = {0x6b1d0c52,0x3a0e,0x4f6e,{0x9b,0x51,0x47,0x4b,0x57,0x46,0x50,0x00}};
    g.Data4[7] = (BYTE)(i + 1);
    return g;
}

static int add_ranges(FWPM_FILTER_CONDITION0 *c, FWP_RANGE0 *store, const GUID *field, const Range *r, int n)
{
    for (int i = 0; i < n; i++) {
        store[i].valueLow.type = store[i].valueHigh.type = FWP_UINT32;
        store[i].valueLow.uint32 = r[i].lo; store[i].valueHigh.uint32 = r[i].hi;
        c[i].fieldKey = *field; c[i].matchType = FWP_MATCH_RANGE;
        c[i].conditionValue.type = FWP_RANGE_TYPE; c[i].conditionValue.rangeValue = &store[i];
    }
    return n;
}

static int not_loopback(FWPM_FILTER_CONDITION0 *c)
{
    c->fieldKey = FWPM_CONDITION_FLAGS; c->matchType = FWP_MATCH_FLAGS_NONE_SET;
    c->conditionValue.type = FWP_UINT32; c->conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
    return 1;
}

static DWORD add_filter(HANDLE e, int index, const wchar_t *name, const GUID *layer, BYTE weight, BOOL permit, FWPM_FILTER_CONDITION0 *c, int n)
{
    FWPM_FILTER0 f = {0};
    f.filterKey = shield_key(index); f.displayData.name = (wchar_t *)name;
    f.flags = FWPM_FILTER_FLAG_PERSISTENT; f.providerKey = (GUID *)&SHIELD_PROVIDER;
    f.layerKey = *layer; f.subLayerKey = SHIELD_SUBLAYER;
    f.weight.type = FWP_UINT8; f.weight.uint8 = weight;
    f.action.type = permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
    f.numFilterConditions = n; f.filterCondition = c;
    return FwpmFilterAdd0(e, &f, NULL, NULL);
}

static DWORD shield_apply(const UINT32 *own, int own_count, UINT64 luid)
{
    const Range gateway = { vm_gateway(), vm_gateway() };
    HANDLE e = NULL; DWORD r; Range mine[MAX_OWN]; int n;
    FWPM_FILTER_CONDITION0 c[2 * MAX_OWN + 8]; FWP_RANGE0 a[MAX_OWN], b[MAX_OWN];
    FWPM_PROVIDER0 p = {0}; FWPM_SUBLAYER0 s = {0};
    for (int i = 0; i < own_count; i++) mine[i].lo = mine[i].hi = own[i];
    r = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &e);
    if (r) return r;
    r = FwpmTransactionBegin0(e, 0);
    if (r) { FwpmEngineClose0(e); return r; }
    p.providerKey = SHIELD_PROVIDER; p.displayData.name = L"App Sandbox"; p.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
    r = FwpmProviderAdd0(e, &p, NULL);
    if (r && r != (DWORD)FWP_E_ALREADY_EXISTS) goto done;
    s.subLayerKey = SHIELD_SUBLAYER; s.displayData.name = L"App Sandbox VM isolation"; s.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    s.providerKey = (GUID *)&SHIELD_PROVIDER; s.weight = 0xFFF0;
    r = FwpmSubLayerAdd0(e, &s, NULL);
    if (r && r != (DWORD)FWP_E_ALREADY_EXISTS) goto done;
    for (int i = 0; i < SHIELD_FILTERS; i++) {
        GUID k = shield_key(i); r = FwpmFilterDeleteByKey0(e, &k);
        if (r && r != (DWORD)FWP_E_FILTER_NOT_FOUND) goto done;
    }
    /* NAT can make a VM look like this PC talking to itself, which both Windows firewalls allow.
       Only a real self-connection has the loopback flag. */
    if (own_count) {
        ZeroMemory(c, sizeof(c)); n = not_loopback(c);
        n += add_ranges(c + n, a, &FWPM_CONDITION_IP_LOCAL_ADDRESS, mine, own_count);
        n += add_ranges(c + n, b, &FWPM_CONDITION_IP_REMOTE_ADDRESS, mine, own_count);
        r = add_filter(e, 0, L"App Sandbox: VM to this PC (translated)", &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, 8, FALSE, c, n);
        if (r) goto done;
    }
    ZeroMemory(c, sizeof(c)); n = not_loopback(c);
    n += add_ranges(c + n, a, &FWPM_CONDITION_IP_REMOTE_ADDRESS, &g_vm_net, 1);
    r = add_filter(e, 1, L"App Sandbox: VM to this PC (source)", &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, 1, FALSE, c, n);
    if (r) goto done;
    ZeroMemory(c, sizeof(c)); n = not_loopback(c);
    n += add_ranges(c + n, a, &FWPM_CONDITION_IP_LOCAL_ADDRESS, &gateway, 1);
    r = add_filter(e, 2, L"App Sandbox: VM to this PC (gateway)", &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, 1, FALSE, c, n);
    if (r) goto done;
    ZeroMemory(c, sizeof(c)); n = add_ranges(c, a, &FWPM_CONDITION_IP_REMOTE_ADDRESS, &g_vm_net, 1);
    c[n].fieldKey = FWPM_CONDITION_IP_PROTOCOL; c[n].matchType = FWP_MATCH_EQUAL; c[n].conditionValue.type = FWP_UINT8; c[n++].conditionValue.uint8 = IPPROTO_UDP;
    for (int port = 53; port <= 67; port += 14) {
        c[n].fieldKey = FWPM_CONDITION_IP_LOCAL_PORT; c[n].matchType = FWP_MATCH_EQUAL; c[n].conditionValue.type = FWP_UINT16; c[n++].conditionValue.uint16 = (UINT16)port;
    }
    r = add_filter(e, 3, L"App Sandbox: VM may use DNS and DHCP", &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, 4, TRUE, c, n);
    if (r) goto done;
    if (luid) {
        ZeroMemory(c, sizeof(c));
        c[0].fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE; c[0].matchType = FWP_MATCH_EQUAL; c[0].conditionValue.type = FWP_UINT64; c[0].conditionValue.uint64 = &luid;
        r = add_filter(e, 4, L"App Sandbox: no IPv6 from VMs", &FWPM_LAYER_INBOUND_IPPACKET_V6, 8, FALSE, c, 1);
        if (r) goto done;
        /* The Hyper-V firewall always lets this PC into a VM, whatever our rules say. */
        ZeroMemory(c, sizeof(c)); n = not_loopback(c);
        n += add_ranges(c + n, a, &FWPM_CONDITION_IP_REMOTE_ADDRESS, &g_vm_net, 1);
        r = add_filter(e, 5, L"App Sandbox: this PC to VMs", &FWPM_LAYER_ALE_AUTH_CONNECT_V4, 1, FALSE, c, n);
        if (r) goto done;
        ZeroMemory(c, sizeof(c)); n = add_ranges(c, a, &FWPM_CONDITION_IP_REMOTE_ADDRESS, &g_vm_net, 1);
        c[n].fieldKey = FWPM_CONDITION_IP_PROTOCOL; c[n].matchType = FWP_MATCH_EQUAL; c[n].conditionValue.type = FWP_UINT8; c[n++].conditionValue.uint8 = IPPROTO_TCP;
        c[n].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT; c[n].matchType = FWP_MATCH_EQUAL; c[n].conditionValue.type = FWP_UINT16; c[n++].conditionValue.uint16 = HELPER_PORT;
        r = add_filter(e, 6, L"App Sandbox: program names from VMs", &FWPM_LAYER_ALE_AUTH_CONNECT_V4, 4, TRUE, c, n);
        if (r) goto done;
        ZeroMemory(c, sizeof(c)); n = add_ranges(c, a, &FWPM_CONDITION_IP_REMOTE_ADDRESS, &g_vm_net, 1);
        c[n].fieldKey = FWPM_CONDITION_IP_PROTOCOL; c[n].matchType = FWP_MATCH_EQUAL; c[n].conditionValue.type = FWP_UINT8; c[n++].conditionValue.uint8 = IPPROTO_UDP;
        for (int port = 53; port <= 67; port += 14) {
            c[n].fieldKey = FWPM_CONDITION_IP_LOCAL_PORT; c[n].matchType = FWP_MATCH_EQUAL; c[n].conditionValue.type = FWP_UINT16; c[n++].conditionValue.uint16 = (UINT16)port;
        }
        r = add_filter(e, 7, L"App Sandbox: DNS and DHCP replies to VMs", &FWPM_LAYER_ALE_AUTH_CONNECT_V4, 4, TRUE, c, n);
        if (r) goto done;
    }
    r = FwpmTransactionCommit0(e);
    FwpmEngineClose0(e);
    return r;
done:
    FwpmTransactionAbort0(e);
    FwpmEngineClose0(e);
    return r;
}

static int shield_count(void)
{
    HANDLE e; int found = 0;
    if (FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &e)) return -1;
    for (int i = 0; i < SHIELD_FILTERS; i++) {
        FWPM_FILTER0 *f; GUID k = shield_key(i);
        if (!FwpmFilterGetByKey0(e, &k, &f)) { found++; FwpmFreeMemory0((void **)&f); }
    }
    FwpmEngineClose0(e);
    return found;
}

static DWORD shield_ensure(BOOL *adapter, UINT64 *found)
{
    static UINT32 last[MAX_OWN]; static int last_count = -1; static UINT64 last_luid;
    UINT32 all[MAX_OWN], own[MAX_OWN]; UINT64 luid; int n = 0, count = own_addresses(all, MAX_OWN, &luid), want; DWORD r;
    if (count < 0) { *found = vm_luid(); *adapter = *found != 0; return ERROR_NOT_READY; }
    ZeroMemory(own, sizeof(own));
    for (int i = 0; i < count; i++) if (!is_gateway(all[i])) own[n++] = all[i];
    want = 3 + (n > 0) + (luid ? 4 : 0);
    *adapter = luid != 0; *found = luid;
    if (n == last_count && luid == last_luid && !memcmp(own, last, sizeof(own)) && shield_count() == want) return 0;
    r = shield_apply(own, n, luid);
    if (r) { last_count = -1; return r; }
    memcpy(last, own, sizeof(own)); last_count = n; last_luid = luid;
    return shield_count() == want ? 0 : ERROR_INVALID_STATE;
}

static int parse_dns(const BYTE *b, int len, wchar_t site[254], UINT32 *ips, int cap)
{
    int p = 12, out = 0, answers, n = 0;
    if (len < 12 || !(b[2] & 0x80) || (b[4] << 8 | b[5]) != 1) return 0;
    answers = b[6] << 8 | b[7];
    for (;;) {
        int label;
        if (p >= len) return 0;
        label = b[p++];
        if (!label) break;
        if (label > 63 || p + label > len || out + label + 1 >= 254) return 0;
        if (out) site[out++] = L'.';
        while (label--) { BYTE ch = b[p++]; site[out++] = (wchar_t)(ch >= 'A' && ch <= 'Z' ? ch + 32 : ch); }
    }
    site[out] = 0;
    if (!valid_site(site)) return 0;
    p += 4;
    for (int i = 0; i < answers && i < 64 && n < cap; i++) {
        int type, rd;
        while (p < len && b[p] && b[p] < 192) p += b[p] + 1;
        if (p >= len) break;
        p += b[p] ? 2 : 1;
        if (p + 10 > len) break;
        type = b[p] << 8 | b[p + 1]; rd = b[p + 8] << 8 | b[p + 9]; p += 10;
        if (p + rd > len) break;
        if (type == 1 && rd == 4) ips[n++] = IP4(b[p], b[p + 1], b[p + 2], b[p + 3]);
        p += rd;
    }
    return n;
}

static int resolve_at_gateway(UINT32 gw, const wchar_t *site, UINT32 *ips, int cap)
{
    int n = 0;
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP); SOCKADDR_IN a = {0}; DWORD wait = 1500; BYTE q[300] = {0}, r[1500]; int len = 12, got;
    GUID g; wchar_t name[254]; const wchar_t *part = site;
    CoCreateGuid(&g); q[0] = (BYTE)g.Data1; q[1] = (BYTE)(g.Data1 >> 8); q[2] = 1; q[5] = 1;
    for (;;) {
        const wchar_t *dot = wcschr(part, L'.'); int l = dot ? (int)(dot - part) : (int)wcslen(part);
        q[len++] = (BYTE)l; while (l--) q[len++] = (BYTE)*part++;
        if (!dot) break;
        part = dot + 1;
    }
    len += 2; q[len - 1] = 0; q[len++] = 1; q[len++] = 0; q[len++] = 1;
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(gw); a.sin_port = htons(53);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&wait, sizeof(wait));
    if (s != INVALID_SOCKET && !connect(s, (SOCKADDR *)&a, sizeof(a)) && send(s, (char *)q, len, 0) == len &&
        (got = recv(s, (char *)r, sizeof(r), 0)) > 12 && r[0] == q[0] && r[1] == q[1]) {
        n = parse_dns(r, got, name, ips, cap);
        if (n && wcscmp(name, site)) n = 0;
    }
    if (s != INVALID_SOCKET) closesocket(s);
    return n;
}

static int resolve(const wchar_t *site, UINT32 *ips, int cap)
{
    int n = 0; UINT32 gw = find_gateway(); ADDRINFOW hint = {0}, *all = NULL;
    if (gw) n = resolve_at_gateway(gw, site, ips, cap);
    hint.ai_family = AF_INET; hint.ai_socktype = SOCK_STREAM;
    if (!GetAddrInfoW(site, NULL, &hint, &all)) {
        for (ADDRINFOW *i = all; i && n < cap; i = i->ai_next) ips[n++] = ntohl(((SOCKADDR_IN *)i->ai_addr)->sin_addr.s_addr);
        FreeAddrInfoW(all);
    }
    return n;
}

typedef struct { wchar_t site[254]; } SiteWork;

typedef enum { NAMES_CLAIMED, NAMES_FROM_WINDOWS } NameSource;

static void name_address_locked(UINT64 vm, const wchar_t *site, UINT32 ip, NameSource source)
{
    Name *n = NULL; int oldest = 0; BOOL same_site;
    for (int i = 0; i < g_name_count && !n; i++) {
        if (g_names[i].vm == vm && g_names[i].ip == ip && (vm != SAVED_SITE || !wcscmp(g_names[i].site, site))) n = &g_names[i];
        if (g_names[i].at < g_names[oldest].at) oldest = i;
    }
    same_site = n && !wcscmp(n->site, site);
    if (!n) n = &g_names[g_name_count < MAX_NAMES ? g_name_count++ : oldest];
    n->from_windows = source == NAMES_FROM_WINDOWS || (same_site && n->from_windows);
    n->vm = vm; n->ip = ip; n->at = GetTickCount64(); wcscpy_s(n->site, 254, site);
}

static void CALLBACK apply_site(PTP_CALLBACK_INSTANCE inst, void *context)
{
    SiteWork *w = context; UINT32 ips[64]; int n = resolve(w->site, ips, 64); (void)inst;
    AcquireSRWLockExclusive(&g_lock);
    for (int k = 0; k < n; k++) name_address_locked(SAVED_SITE, w->site, ips[k], NAMES_FROM_WINDOWS);
    for (int i = 0; i < g_rule_count; i++) {
        const NetGateRule *r = &g_rules[i];
        if (!rule_matches(r, w->site, NULL, r->port, r->udp)) continue;
        for (int k = 0; k < n; k++) if (!is_local(ips[k])) apply_rule_to_locked(r, ips[k]);
    }
    ReleaseSRWLockExclusive(&g_lock);
    free(w);
}

static void start_site(const wchar_t *site)
{
    SiteWork *w = malloc(sizeof(*w));
    if (!w) return;
    wcscpy_s(w->site, 254, site);
    if (!TrySubmitThreadpoolCallback(apply_site, w, &g_env)) free(w);
}

static BOOL remember_names(UINT64 vm, const wchar_t *site, const UINT32 *ips, int n, NameSource source)
{
    BOOL match = FALSE, blocked = TRUE;
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < n; i++) name_address_locked(vm, site, ips[i], source);
    for (int i = 0; i < g_rule_count; i++) {
        const NetGateRule *r = &g_rules[i];
        if (!rule_matches(r, site, NULL, r->port, r->udp)) continue;
        match = TRUE;
        if (r->allow && source != NAMES_FROM_WINDOWS) continue;
        for (int k = 0; k < n; k++) if (!is_local(ips[k]) && !apply_rule_to_locked(r, ips[k]) && !r->allow) blocked = FALSE;
    }
    for (int i = 0; i < g_answer_count; i++) {
        Answer *a = &g_answers[i];
        if (wcscmp(a->view.title, site) || (a->view.allow && (a->view.vm != vm || source != NAMES_FROM_WINDOWS))) continue;
        for (int k = 0; k < n; k++) if (!is_local(ips[k])) add_answer_ip(a, ips[k]);
        if (!apply_answer_locked(a) && !a->view.allow) blocked = FALSE;
    }
    ReleaseSRWLockExclusive(&g_lock);
    if (match && source != NAMES_FROM_WINDOWS) start_site(site);
    return blocked;
}

static BOOL questions_come_from_inspect(UINT32 src)
{
    BOOL yes = FALSE;
    AcquireSRWLockShared(&g_lock);
    for (int i = 0; i < MAX_SLOTS; i++) if (g_slots[i].used && g_slots[i].inspect && g_slots[i].ip == src) yes = TRUE;
    ReleaseSRWLockShared(&g_lock);
    return yes;
}

static BOOL same_network(const void *luid) { return !g_stop && vm_luid() == *(const UINT64 *)luid; }

static DWORD WINAPI gateway_traffic_thread(void *unused)
{
    BYTE *b = malloc(65536); (void)unused;
    while (b && wait_for_network()) {
        UINT64 luid = vm_luid(); UINT32 gw = find_gateway(); SOCKADDR_IN a = {0}; DWORD mode = RCVALL_IPLEVEL, wait = 2000, got; SOCKET s;
        if (!gw) { Sleep(500); continue; }
        s = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
        a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(gw);
        if (s == INVALID_SOCKET || bind(s, (SOCKADDR *)&a, sizeof(a)) || WSAIoctl(s, SIO_RCVALL, &mode, sizeof(mode), NULL, 0, &got, NULL, NULL)) {
            if (s != INVALID_SOCKET) closesocket(s);
            Sleep(1500); continue;
        }
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&wait, sizeof(wait));
        g_dns_running = TRUE; wake_worker(FALSE);
        while (!g_stop) {
            int n = recv(s, (char *)b, 65536, 0), h; UINT32 from, to;
            if (!same_network(&luid)) break;
            if (n < 0) { if (WSAGetLastError() == WSAETIMEDOUT) continue; break; }
            if (n < 20) continue;
            from = IP4(b[12], b[13], b[14], b[15]);
            if (is_vm(from)) InterlockedExchange64((LONG64 *)&g_vm_traffic, GetTickCount64());
            h = (b[0] & 15) * 4;
            to = IP4(b[16], b[17], b[18], b[19]);
            if (net_dns_running() && !questions_come_from_inspect(to)) continue;
            if (from == gw && b[9] == IPPROTO_UDP && n > h + 20 && (b[h] << 8 | b[h + 1]) == 53) {
                wchar_t site[254]; UINT32 ips[64]; int count = parse_dns(b + h + 8, n - h - 8, site, ips, 64);
                UINT64 vm;
                AcquireSRWLockShared(&g_lock); vm = vm_at_locked(to); ReleaseSRWLockShared(&g_lock);
                if (count && vm) remember_names(vm, site, ips, count, NAMES_CLAIMED);
            }
        }
        closesocket(s);
        g_dns_running = FALSE; wake_worker(FALSE);
    }
    free(b);
    return 0;
}

static DWORD WINAPI lookup_thread(void *unused)
{
    (void)unused;
    while (wait_for_network()) {
        const UINT64 luid = vm_luid(); const UINT32 gateway = find_gateway();
        if (gateway) net_dns_serve(gateway, same_network, &luid);
        if (!g_stop) Sleep(gateway ? 2000 : 500);
    }
    return 0;
}

static BOOL log_due(UINT32 ip, int port)
{
    int slot = (int)((ip * 2654435761u ^ (UINT32)port) & 255); BOOL due; ULONGLONG now = GetTickCount64();
    AcquireSRWLockExclusive(&g_lock);
    due = g_logged[slot].ip != ip || g_logged[slot].port != port || now - g_logged[slot].at > 60000;
    if (due) { g_logged[slot].ip = ip; g_logged[slot].port = port; g_logged[slot].at = now; }
    ReleaseSRWLockExclusive(&g_lock);
    return due;
}

static Waiting *find_waiting(int id)
{
    for (int i = 0; i < g_waiting_count; i++) if (g_waiting[i].view.id == id) return &g_waiting[i];
    return NULL;
}

static void CALLBACK confirm_work(PTP_CALLBACK_INSTANCE inst, void *context)
{
    int id = (int)(INT_PTR)context, n; wchar_t site[256] = L""; UINT32 ip = 0, ips[64]; BOOL match = FALSE; Waiting *w; (void)inst;
    AcquireSRWLockShared(&g_lock);
    w = find_waiting(id);
    if (w) { wcscpy_s(site, 256, w->view.title); ip = w->ips[0]; }
    ReleaseSRWLockShared(&g_lock);
    if (!ip) return;
    n = resolve(site, ips, 64);
    for (int i = 0; i < n; i++) if (ips[i] == ip) match = TRUE;
    AcquireSRWLockExclusive(&g_lock);
    w = find_waiting(id);
    if (w) w->view.confirmed = match;
    ReleaseSRWLockExclusive(&g_lock);
    changed();
}

static BOOL wait_socket(SOCKET s, BOOL write, ULONGLONG until)
{
    ULONGLONG now = GetTickCount64(); int ms = now < until ? (int)(until - now) : 0; fd_set set, err; struct timeval tv = { ms / 1000, (ms % 1000) * 1000 };
    FD_ZERO(&set); FD_SET(s, &set); err = set;
    return select(0, write ? NULL : &set, write ? &set : NULL, &err, &tv) > 0 && FD_ISSET(s, &set);
}

#define VM_HELPER_DEADLINE_MS 1500

static void parse_program_reply(const char *r, int len, wchar_t app[4][260])
{
    wchar_t wide[1200]; int out = 0;
    len = len ? MultiByteToWideChar(CP_UTF8, 0, r, len, wide, ARRAYSIZE(wide)) : 0;
    for (int i = 0, field = 0; i < len && wide[i] != L'\n'; i++) {
        if (wide[i] == L'\t') { if (++field == 4) break; out = 0; }
        else if (out < 259 && ((wide[i] >= 32 && wide[i] < 127) || (wide[i] > 160 && iswalnum(wide[i])))) app[field][out++] = wide[i];
    }
}

static void CALLBACK app_work(PTP_CALLBACK_INSTANCE inst, void *context)
{
    int id = (int)(INT_PTR)context, port = 0, len = 0; UINT32 ip = 0; BOOL udp = FALSE; Waiting *w; u_long nb = 1;
    SOCKADDR_IN a = {0}; SOCKET s; char q[24], r[1200]; wchar_t app[4][260] = {0}; ULONGLONG until = GetTickCount64() + VM_HELPER_DEADLINE_MS; (void)inst;
    AcquireSRWLockShared(&g_lock);
    w = find_waiting(id);
    if (w) { ip = w->vm_ip; port = w->vm_port; udp = w->view.udp; }
    ReleaseSRWLockShared(&g_lock);
    if (!ip || (s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)) == INVALID_SOCKET) return;
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(ip); a.sin_port = htons(HELPER_PORT);
    ioctlsocket(s, FIONBIO, &nb);
    if ((!connect(s, (SOCKADDR *)&a, sizeof(a)) || WSAGetLastError() == WSAEWOULDBLOCK) && wait_socket(s, TRUE, until)) {
        int n = sprintf_s(q, sizeof(q), "%s %d\n", udp ? "UDP" : "TCP", port);
        if (send(s, q, n, 0) == n)
            while (len < (int)sizeof(r) && !memchr(r, '\n', len) && wait_socket(s, FALSE, until) && (n = recv(s, r + len, sizeof(r) - len, 0)) > 0) len += n;
    }
    closesocket(s);
    parse_program_reply(r, len, app);
    if (!app[0][0]) return;
    AcquireSRWLockExclusive(&g_lock);
    w = find_waiting(id);
    if (w) {
        wcsncpy_s(w->view.app, 64, app[0], _TRUNCATE); wcsncpy_s(w->view.app_path, 260, app[1], _TRUNCATE);
        wcsncpy_s(w->view.app_about, 128, app[2], _TRUNCATE); wcsncpy_s(w->view.app_parent, 64, app[3], _TRUNCATE);
    }
    ReleaseSRWLockExclusive(&g_lock);
    changed();
}

static const Name *name_at_locked(UINT64 vm, UINT32 ip)
{
    for (int i = 0; i < g_name_count; i++) if (g_names[i].vm == vm && g_names[i].ip == ip) return &g_names[i];
    return NULL;
}

static const wchar_t *site_at_locked(UINT64 vm, UINT32 ip)
{
    const Name *n = name_at_locked(vm, ip);
    if (!n) n = name_at_locked(SAVED_SITE, ip);
    return n ? n->site : NULL;
}

static BOOL name_allowed_locked(UINT64 vm, const wchar_t *site, const wchar_t *address, int port, BOOL udp)
{
    const Answer *a = find_answer_covering_port(vm, site, port, udp), *b = find_answer_covering_port(vm, address, port, udp);
    if ((a && a->view.allow) || (b && b->view.allow)) return TRUE;
    for (int i = 0; i < g_rule_count; i++) if (g_rules[i].allow && rule_matches(&g_rules[i], site, address, port, udp) && rule_covers_locked(&g_rules[i], vm)) return TRUE;
    return FALSE;
}

static BOOL name_blocked_locked(UINT64 vm, const wchar_t *site, int port, BOOL udp)
{
    if (answered_block(vm, site, port, udp)) return TRUE;
    for (int i = 0; i < g_rule_count; i++) if (!g_rules[i].allow && rule_matches(&g_rules[i], site, NULL, port, udp) && rule_covers_locked(&g_rules[i], vm)) return TRUE;
    return FALSE;
}

static void ask_user(UINT32 src, int src_port, UINT32 dst, int dst_port, BOOL udp, const wchar_t *host)
{
    wchar_t address[16]; const wchar_t *site, *title; Waiting *w = NULL; int id = 0; BOOL has_site = FALSE, full = FALSE; wchar_t shown[256], ports[12]; UINT64 vm;
    ip_text(dst, address);
    AcquireSRWLockExclusive(&g_lock);
    vm = vm_at_locked(src);
    if (!vm || mode_for_claimed_address_locked(src) != NETGATE_ASK || (!host && find_applied(vm, dst, dst_port, udp))) goto out;
    if (src == g_stopped_ip && GetTickCount64() < g_ignore_late_drops_until) goto out;
    site = host ? host : site_at_locked(vm, dst);
    title = site ? site : address;
    if (answered_block(vm, title, dst_port, udp)) goto out;
    for (int i = 0; i < g_rule_count; i++) if (!g_rules[i].allow && rule_matches(&g_rules[i], site, address, dst_port, udp) && rule_covers_locked(&g_rules[i], vm)) goto out;
    for (int i = 0; i < g_waiting_count; i++) if (g_waiting[i].view.vm == vm && g_waiting[i].view.port == dst_port && g_waiting[i].view.udp == udp && !wcscmp(g_waiting[i].view.title, title)) w = &g_waiting[i];
    if (w) {
        BOOL known = FALSE;
        for (int i = 0; i < w->ip_count; i++) if (w->ips[i] == dst) known = TRUE;
        if (!known && w->ip_count < ARRAYSIZE(w->ips)) w->ips[w->ip_count++] = dst;
        goto out;
    }
    if (g_waiting_count == NETGATE_MAX_WAITING) { full = TRUE; goto out; }
    w = &g_waiting[g_waiting_count++];
    ZeroMemory(w, sizeof(*w));
    id = w->view.id = ++g_next_id; wcscpy_s(w->view.title, 256, title); wcscpy_s(shown, 256, title); wcscpy_s(w->view.address, 16, address);
    has_site = w->view.has_site = site != NULL; w->view.confirmed = -1; w->view.udp = udp; w->view.port = dst_port;
    w->view.vm = vm; w->ips[0] = dst; w->ip_count = 1; w->vm_ip = src; w->vm_port = src_port;
    ip_text(src, w->view.vm_address);
    { SYSTEMTIME t; GetLocalTime(&t); swprintf_s(w->view.first_seen, 12, L"%02d:%02d:%02d", t.wHour, t.wMinute, t.wSecond); }
out:
    ReleaseSRWLockExclusive(&g_lock);
    if (full && log_due(0, 0)) ui_log(L"Network: too many requests waiting. Blocking new ones.");
    if (!id) return;
    ports_text(dst_port, ports);
    ui_log(L"Network: asking about %s (%s %s).", shown, udp ? L"UDP" : L"TCP", ports);
    changed();
    if (src_port) TrySubmitThreadpoolCallback(app_work, (void *)(INT_PTR)id, &g_env);
    if (has_site) TrySubmitThreadpoolCallback(confirm_work, (void *)(INT_PTR)id, &g_env);
}

static void on_drop(UINT32 src, int src_port, UINT32 dst, int dst_port, BOOL udp)
{
    wchar_t address[16];
    if (!is_vm(src)) {
        if (is_vm(dst) && !is_gateway(src) && log_due(src, dst_port)) { ip_text(src, address); ui_log(L"Network: blocked incoming %s from %s to VM port %d.", udp ? L"UDP" : L"TCP", address, dst_port); }
        return;
    }
    if (is_local(dst)) {
        ip_text(dst, address);
        if (dst < 0xE0000000 && (dst & 255) != 255 && !(is_gateway(dst) && dst_port == 53) && log_due(dst, dst_port))
            ui_log(L"Network: blocked a VM from reaching this PC or your home network (%s, %s %d).", address, udp ? L"UDP" : L"TCP", dst_port);
        return;
    }
    if (udp && dst == GUEST_FALLBACK_DNS && dst_port == 53 && net_dns_running()) return;
    ask_user(src, src_port, dst, dst_port, udp, NULL);
}

static const Applied *open_for_another_site_locked(UINT64 vm, UINT32 ip, const wchar_t *site)
{
    wchar_t address[16];
    ip_text(ip, address);
    for (int i = 0; i < g_applied_count; i++)
        if (g_applied[i].vm == vm && g_applied[i].allow && g_applied[i].ip == ip && !name_allowed_locked(vm, site, address, g_applied[i].port, g_applied[i].udp)) return &g_applied[i];
    return NULL;
}

static BOOL has_block_locked(UINT64 vm, const wchar_t *site, int mode)
{
    for (int i = 0; i < g_rule_count; i++) if (!g_rules[i].allow && rule_matches(&g_rules[i], site, NULL, g_rules[i].port, g_rules[i].udp) && rule_covers_locked(&g_rules[i], vm)) return TRUE;
    for (int i = 0; mode == NETGATE_ALLOW_ALL && i < g_answer_count; i++) if (g_answers[i].view.vm == vm && !g_answers[i].view.allow && !wcscmp(g_answers[i].view.title, site)) return TRUE;
    return FALSE;
}

static BOOL has_allow_locked(UINT64 vm, const wchar_t *site)
{
    for (int i = 0; i < g_rule_count; i++) if (g_rules[i].allow && rule_matches(&g_rules[i], site, NULL, g_rules[i].port, g_rules[i].udp) && rule_covers_locked(&g_rules[i], vm)) return TRUE;
    for (int i = 0; i < g_answer_count; i++) if (g_answers[i].view.vm == vm && g_answers[i].view.allow && !wcscmp(g_answers[i].view.title, site)) return TRUE;
    return FALSE;
}

#define NAME_HOLD_MS 6000

static BOOL held_for_another_site_locked(UINT64 vm, UINT32 ip, const wchar_t *site, const NetGateRequest **asked)
{
    const Name *other = name_at_locked(vm, ip);
    *asked = NULL;
    if (is_local(ip) || has_allow_locked(vm, site)) return FALSE;
    for (int i = 0; i < g_applied_count; i++) if (g_applied[i].vm == vm && g_applied[i].allow && g_applied[i].ip == ip) return FALSE;
    if (!other || !wcscmp(other->site, site) || has_block_locked(vm, other->site, NETGATE_ALLOW_ALL)) return FALSE;
    for (int i = 0; i < g_waiting_count; i++) {
        if (g_waiting[i].view.vm != vm || wcscmp(g_waiting[i].view.title, other->site)) continue;
        for (int k = 0; k < g_waiting[i].ip_count; k++) if (g_waiting[i].ips[k] == ip) { *asked = &g_waiting[i].view; return TRUE; }
    }
    return GetTickCount64() - other->at < NAME_HOLD_MS;
}

#define BLOCK_DEADLINE_MS 3000
#define ALLOW_DEADLINE_MS 1000

static BOOL wait_for_firewall(DWORD deadline)
{
    ULONGLONG now, until = GetTickCount64() + deadline; LONG64 target; BOOL ok;
    AcquireSRWLockExclusive(&g_lock);
    target = g_jobs_added;
    while (!g_stop && !g_firewall_failed && g_jobs_finished < target && (now = GetTickCount64()) < until) SleepConditionVariableSRW(&g_job_finished, &g_lock, (DWORD)(until - now), 0);
    ok = !g_stop && !g_firewall_failed && g_jobs_finished >= target;
    ReleaseSRWLockExclusive(&g_lock);
    return ok;
}

int netgate_answer_lookup(UINT32 vm_ip, const BYTE *reply, int len, UINT32 ips[64], int *count)
{
    wchar_t site[254]; UINT32 all[64], shared_ip = 0; int mode, port = 0, n = parse_dns(reply, len, site, all, 64); BOOL udp = FALSE, refused = FALSE, block, allow; UINT64 vm;
    *count = 0;
    if (!is_vm(vm_ip) || questions_come_from_inspect(vm_ip)) return REPLY_UNCHANGED;
    if (!n) return REPLY_IF_NO_ADDRESSES;
    AcquireSRWLockShared(&g_lock);
    mode = mode_for_claimed_address_locked(vm_ip); vm = vm_at_locked(vm_ip);
    if (!vm) { ReleaseSRWLockShared(&g_lock); return REPLY_NONE; }
    for (int i = 0; i < n; i++) {
        const Applied *e = mode == NETGATE_ALLOW_ALL || is_local(all[i]) ? NULL : open_for_another_site_locked(vm, all[i], site);
        const NetGateRequest *asked = NULL;
        if (!e && !(mode == NETGATE_ASK && held_for_another_site_locked(vm, all[i], site, &asked))) { ips[(*count)++] = all[i]; continue; }
        if (!e && !asked) continue;
        shared_ip = all[i]; port = e ? e->port : asked->port; udp = e ? e->udp : asked->udp;
        refused = mode == NETGATE_BLOCK || name_blocked_locked(vm, site, port, udp);
    }
    block = has_block_locked(vm, site, mode); allow = mode == NETGATE_ASK && has_allow_locked(vm, site);
    ReleaseSRWLockShared(&g_lock);
    if (!*count) {
        if (refused) return REPLY_EMPTY;
        if (shared_ip) ask_user(vm_ip, 0, shared_ip, port, udp, site);
        return REPLY_NONE;
    }
    if (!remember_names(vm, site, ips, *count, NAMES_FROM_WINDOWS)) return REPLY_NONE;
    if (block) return wait_for_firewall(BLOCK_DEADLINE_MS) ? REPLY_ADDRESSES : REPLY_NONE;
    if (allow) wait_for_firewall(ALLOW_DEADLINE_MS);
    return REPLY_ADDRESSES;
}

/* "... length 66: 1.2.3.4.55066 > 1.1.1.1.443: Flags [S], ..." or "... ip: 1.2.3.4.5 > ...".
   Use only the first match. The VM controls the text after it. */
static BOOL parse_drop(const char *line, UINT32 *src, int *sport, UINT32 *dst, int *dport, BOOL *udp)
{
    const char *p = strstr(line, "ip: "), *q = strstr(line, ", length "); unsigned a[10]; int used = 0;
    if (strncmp(line, "\tDrop: ", 7)) return FALSE;
    if (p == line + 7) p += 4;
    else { if (!q) return FALSE; p = strstr(q, ": "); if (!p) return FALSE; p += 2; }
    if (sscanf_s(p, "%3u.%3u.%3u.%3u.%5u > %3u.%3u.%3u.%3u.%5u: %n", &a[0], &a[1], &a[2], &a[3], &a[4], &a[5], &a[6], &a[7], &a[8], &a[9], &used) != 10 || !used) return FALSE;
    for (int i = 0; i < 10; i++) if (a[i] > (i % 5 == 4 ? 65535u : 255u)) return FALSE;
    p += used; *udp = strncmp(p, "Flags [", 7) != 0;
    if (!*udp && (p[7] != 'S' || strspn(p + 7, "SEW") != (size_t)(strchr(p, ']') ? strchr(p, ']') - (p + 7) : 0))) return FALSE;
    *src = IP4(a[0], a[1], a[2], a[3]); *sport = a[4]; *dst = IP4(a[5], a[6], a[7], a[8]); *dport = a[9];
    return TRUE;
}

static HANDLE run_system_tool(const wchar_t *name, const wchar_t *args, HANDLE *process)
{
    wchar_t exe[MAX_PATH], cmd[512]; HANDLE read = NULL, write = NULL, nul; SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    STARTUPINFOEXW si = {0}; PROCESS_INFORMATION pi = {0}; SIZE_T size = 0; BOOL ok = FALSE; HANDLE inherit[2];
    if (!GetSystemDirectoryW(exe, MAX_PATH) || wcscat_s(exe, MAX_PATH, L"\\") || wcscat_s(exe, MAX_PATH, name)) return NULL;
    swprintf_s(cmd, 512, L"\"%s\" %s", exe, args);
    if (!CreatePipe(&read, &write, &sa, 65536)) return NULL;
    SetHandleInformation(read, HANDLE_FLAG_INHERIT, 0);
    nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
    si.StartupInfo.cb = sizeof(si); si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = nul; si.StartupInfo.hStdOutput = si.StartupInfo.hStdError = write;
    inherit[0] = write; inherit[1] = nul;
    InitializeProcThreadAttributeList(NULL, 1, 0, &size);
    si.lpAttributeList = malloc(size);
    if (si.lpAttributeList && InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &size)) {
        ok = UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit, sizeof(inherit), NULL, NULL) &&
            CreateProcessW(exe, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &si.StartupInfo, &pi);
        DeleteProcThreadAttributeList(si.lpAttributeList);
    }
    free(si.lpAttributeList);
    CloseHandle(write); CloseHandle(nul);
    if (!ok) { CloseHandle(read); return NULL; }
    CloseHandle(pi.hThread);
    *process = pi.hProcess;
    return read;
}

static void pktmon(const wchar_t *args, char *out, DWORD cap)
{
    HANDLE process, pipe = run_system_tool(L"pktmon.exe", args, &process); DWORD n, used = 0; char spare[512];
    if (out) out[0] = 0;
    if (!pipe) return;
    while (ReadFile(pipe, out && used + 1 < cap ? out + used : spare, out && used + 1 < cap ? cap - used - 1 : sizeof(spare), &n, NULL) && n)
        if (out && used + 1 < cap) { used += n; out[used] = 0; }
    CloseHandle(pipe);
    WaitForSingleObject(process, 5000);
    CloseHandle(process);
}

static void delete_capture(void)
{
    wchar_t path[MAX_PATH];
    net_folder_default(L"network-capture.etl", path, MAX_PATH);
    DeleteFileW(path);
}

static void stop_capture(void)
{
    BOOL running;
    AcquireSRWLockShared(&g_lock); running = g_pktmon != NULL; ReleaseSRWLockShared(&g_lock);
    if (!running) return;
    pktmon(L"stop", NULL, 0); pktmon(L"filter remove", NULL, 0);
    AcquireSRWLockShared(&g_lock);
    if (g_pktmon) { TerminateProcess(g_pktmon, 0); WaitForSingleObject(g_pktmon, 2000); }
    ReleaseSRWLockShared(&g_lock);
    delete_capture();
}

static BOOL has_filter_row(const char *list)
{
    for (const char *p = list; p; p = strchr(p, '\n')) {
        while (*p == '\n' || *p == '\r' || *p == ' ') p++;
        if (*p >= '0' && *p <= '9') return TRUE;
        if (!*p) break;
    }
    return FALSE;
}

static DWORD WINAPI drop_thread(void *unused)
{
    char list[8192], line[2048]; wchar_t net[16], add_filter_for_vms[64]; (void)unused;
    ip_text(g_vm_net.lo, net); swprintf_s(add_filter_for_vms, ARRAYSIZE(add_filter_for_vms), L"filter add AsbGate -i %s/24", net);
    while (wait_for_network()) {
        HANDLE process = NULL, pipe; wchar_t path[MAX_PATH], args[MAX_PATH + 160]; BYTE b[4096]; DWORD n; int len = 0;
        pktmon(L"filter list", list, sizeof(list));
        if (strstr(list, "AsbGate")) { pktmon(L"stop", NULL, 0); pktmon(L"filter remove", NULL, 0); }
        else if (has_filter_row(list)) {
            wcscpy_s(g_drops_error, 128, L"another program is using Windows' packet monitor");
            wake_worker(FALSE);
            for (int i = 0; i < 10 && !g_stop; i++) Sleep(500);
            continue;
        }
        pktmon(add_filter_for_vms, NULL, 0);
        delete_capture();
        net_folder_default(L"network-capture.etl", path, MAX_PATH);
        swprintf_s(args, ARRAYSIZE(args), L"start --capture --type drop --comp all --pkt-size 128 -m real-time --file-size 16 --file-name \"%s\"", path);
        pipe = run_system_tool(L"pktmon.exe", args, &process);
        if (pipe) {
            AcquireSRWLockExclusive(&g_lock); g_pktmon = process; ReleaseSRWLockExclusive(&g_lock);
            if (g_stop || !vm_luid()) stop_capture();
            while (ReadFile(pipe, b, sizeof(b), &n, NULL) && n) {
                for (DWORD i = 0; i < n; i++) {
                    UINT32 src, dst; int sport, dport; BOOL udp;
                    if (b[i] != '\n') { if (len < (int)sizeof(line) - 1) line[len++] = (char)b[i]; continue; }
                    line[len] = 0; len = 0;
                    if (!g_drops_running && strstr(line, "Processing")) { g_drops_running = TRUE; g_drops_error[0] = 0; wake_worker(FALSE); }
                    if (parse_drop(line, &src, &sport, &dst, &dport, &udp) && !questions_come_from_inspect(src)) on_drop(src, sport, dst, dport, udp);
                }
            }
            CloseHandle(pipe);
            AcquireSRWLockExclusive(&g_lock); g_pktmon = NULL; ReleaseSRWLockExclusive(&g_lock);
            CloseHandle(process);
        }
        g_drops_running = FALSE;
        if (!g_stop && vm_luid()) { wcscpy_s(g_drops_error, 128, L"Windows' packet monitor stopped and is restarting"); wake_worker(FALSE); Sleep(2000); }
    }
    return 0;
}

static UINT32 slots_now(BOOL ready_only)
{
    UINT32 mask;
    AcquireSRWLockShared(&g_lock); mask = slots_locked(ready_only); ReleaseSRWLockShared(&g_lock);
    return mask;
}

static HRESULT write_applied(int slot, const Applied *a)
{
    wchar_t name[32], address[16], port[12]; const wchar_t *list = address; const BOOL in = a->ip == INTO_VM_MARKER, pc = in || a->ip == THIS_PC_MARKER; HRESULT hr;
    swprintf_s(name, 32, only_for_allow_all(a) ? L"Open-%d" : L"Rule-%d", a->seq); ports_text(a->port, port); ip_text(pc ? vm_gateway() : a->ip, address);
    hr = fw_add(slot, name, in, a->allow, &list, 1, a->udp ? L"UDP" : L"TCP", port);
    return hr == WBEM_E_ALREADY_EXISTS ? S_OK : hr;
}

static HRESULT add_applied(int slot, const Applied *a)
{
    BOOL skip;
    AcquireSRWLockShared(&g_lock); skip = g_slots[slot].vm != a->vm || (g_slots[slot].inspect && a->ip != INTO_VM_MARKER) || (only_for_allow_all(a) && g_slots[slot].open != OPEN_ALL); ReleaseSRWLockShared(&g_lock);
    return skip ? S_OK : write_applied(slot, a);
}

static HRESULT copy_applied(int slot, Applied **all, int *count)
{
    *all = malloc(sizeof(g_applied));
    if (!*all) return E_OUTOFMEMORY;
    *count = 0;
    AcquireSRWLockShared(&g_lock);
    for (int i = 0; i < g_applied_count; i++) if (g_applied[i].vm == g_slots[slot].vm) (*all)[(*count)++] = g_applied[i];
    ReleaseSRWLockShared(&g_lock);
    return S_OK;
}

static HRESULT block_other_name_servers(int slot)
{
    wchar_t below[32], above[32]; const wchar_t *all_but_gateway[] = { below, above }; HRESULT hr;
    range_text(0, vm_gateway() - 1, below); range_text(vm_gateway() + 1, 0xFFFFFFFF, above);
    hr = fw_add(slot, L"AllowAll-Dns1", FALSE, FALSE, all_but_gateway, ARRAYSIZE(all_but_gateway), L"UDP", L"53");
    if (SUCCEEDED(hr)) hr = fw_add(slot, L"AllowAll-Dns2", FALSE, FALSE, all_but_gateway, ARRAYSIZE(all_but_gateway), L"TCP", L"53");
    if (SUCCEEDED(hr)) hr = fw_add(slot, L"AllowAll-Dns3", FALSE, FALSE, all_but_gateway, ARRAYSIZE(all_but_gateway), L"TCP", L"853");
    return hr;
}

static HRESULT add_temporary_blocks(int slot)
{
    Applied *all; int n; HRESULT hr = copy_applied(slot, &all, &n);
    if (FAILED(hr)) return hr;
    for (int i = 0; i < n && SUCCEEDED(hr); i++) if (only_for_allow_all(&all[i])) hr = write_applied(slot, &all[i]);
    free(all);
    return hr;
}

static HRESULT update_open(int slot)
{
    int open, was; HRESULT hr = S_OK;
    wchar_t tunnel[8];
    AcquireSRWLockShared(&g_lock);
    was = g_slots[slot].open; swprintf_s(tunnel, 8, L"%d", g_slots[slot].inspect);
    open = !g_slots[slot].used ? OPEN_NONE : g_slots[slot].inspect ? OPEN_TUNNEL : slot_mode_locked(&g_slots[slot]) == NETGATE_ALLOW_ALL ? OPEN_ALL : OPEN_NONE;
    ReleaseSRWLockShared(&g_lock);
    if (open == was) return S_OK;
    if (was) hr = fw_clear_slot(slot, was == OPEN_ALL ? L"AllowAll" : L"Tunnel");
    if (SUCCEEDED(hr) && was == OPEN_ALL) hr = fw_clear_slot(slot, L"Open-");
    if (SUCCEEDED(hr) && open == OPEN_ALL) hr = add_temporary_blocks(slot);
    if (SUCCEEDED(hr) && open == OPEN_ALL) hr = block_other_name_servers(slot);
    if (SUCCEEDED(hr) && open == OPEN_ALL) hr = fw_allow_internet(slot);
    if (SUCCEEDED(hr) && open == OPEN_TUNNEL) hr = fw_add_for_gateway(slot, L"Tunnel", FALSE, TRUE, L"UDP", tunnel);
    AcquireSRWLockExclusive(&g_lock);
    if (SUCCEEDED(hr) && g_slots[slot].ready) g_slots[slot].open = open;
    ReleaseSRWLockExclusive(&g_lock);
    return hr;
}

static HRESULT update_home_access(int slot)
{
    static UINT32 want[NETGATE_MAX_RULES]; int n = 0, kept = 0; HRESULT hr;
    AcquireSRWLockShared(&g_lock);
    for (int i = 0; i < g_applied_count && n < ARRAYSIZE(want); i++) {
        const Applied *a = &g_applied[i];
        if (g_slots[slot].used && !g_slots[slot].inspect && a->vm == g_slots[slot].vm && a->allow && !a->temporary && in_ranges(a->ip, HOME_NETS, ARRAYSIZE(HOME_NETS))) want[n++] = a->ip;
    }
    ReleaseSRWLockShared(&g_lock);
    qsort(want, n, sizeof(*want), compare_ips);
    for (int i = 0; i < n; i++) if (!kept || want[kept - 1] != want[i]) want[kept++] = want[i];
    if (kept == g_home_open[slot].count && !memcmp(want, g_home_open[slot].ips, kept * sizeof(*want))) return S_OK;
    hr = fw_clear_slot(slot, L"Base-Local");
    if (SUCCEEDED(hr)) hr = add_local_block(slot, want, kept);
    if (FAILED(hr)) return hr;
    memcpy(g_home_open[slot].ips, want, kept * sizeof(*want)); g_home_open[slot].count = kept;
    return S_OK;
}

typedef struct { UINT32 vm_ip; int port; BOOL udp, into_vm, only_app_sandbox; } PcOpen;
static HANDLE g_pc_engine; static PcOpen g_pc_open[NETGATE_MAX_RULES]; static int g_pc_open_count; static UINT64 g_pc_luid;

static DWORD add_vm_filter(HANDLE e, const PcOpen *o)
{
    FWPM_FILTER_CONDITION0 c[4] = {0}; FWP_RANGE0 vm, ports = {0}; const Range to = { o->vm_ip, o->vm_ip }; FWPM_FILTER0 f = {0}; FWP_BYTE_BLOB *us = NULL; wchar_t exe[MAX_PATH]; int n; DWORD r;
    ports.valueLow.type = ports.valueHigh.type = FWP_UINT16; ports.valueLow.uint16 = (UINT16)netgate_first_port(o->port); ports.valueHigh.uint16 = (UINT16)netgate_last_port(o->port);
    n = add_ranges(c, &vm, &FWPM_CONDITION_IP_REMOTE_ADDRESS, &to, 1);
    c[n].fieldKey = FWPM_CONDITION_IP_PROTOCOL; c[n].matchType = FWP_MATCH_EQUAL; c[n].conditionValue.type = FWP_UINT8; c[n++].conditionValue.uint8 = o->udp ? IPPROTO_UDP : IPPROTO_TCP;
    c[n].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT; c[n].matchType = FWP_MATCH_RANGE; c[n].conditionValue.type = FWP_RANGE_TYPE; c[n++].conditionValue.rangeValue = &ports;
    if (o->only_app_sandbox) {
        const DWORD len = GetModuleFileNameW(NULL, exe, MAX_PATH);
        if (!len || len >= MAX_PATH) return ERROR_BAD_PATHNAME;
        r = FwpmGetAppIdFromFileName0(exe, &us);
        if (r) return r;
        c[n].fieldKey = FWPM_CONDITION_ALE_APP_ID; c[n].matchType = FWP_MATCH_EQUAL; c[n].conditionValue.type = FWP_BYTE_BLOB_TYPE; c[n++].conditionValue.byteBlob = us;
    }
    f.displayData.name = o->only_app_sandbox ? L"App Sandbox may use these ports of one VM" : L"App Sandbox: this PC may use these ports of one VM";
    f.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4; f.subLayerKey = SHIELD_SUBLAYER;
    f.weight.type = FWP_UINT8; f.weight.uint8 = 4; f.action.type = FWP_ACTION_PERMIT;
    f.numFilterConditions = n; f.filterCondition = c;
    r = FwpmFilterAdd0(e, &f, NULL, NULL);
    if (us) FwpmFreeMemory0((void **)&us);
    return r;
}

static DWORD add_pc_filter(HANDLE e, const PcOpen *o, UINT64 *luid)
{
    FWPM_FILTER_CONDITION0 c[8] = {0}; FWP_RANGE0 vm, pc, ports = {0}; FWPM_FILTER0 f = {0}; const Range from = { o->vm_ip, o->vm_ip }, gateway = { vm_gateway(), vm_gateway() }; int n;
    ports.valueLow.type = ports.valueHigh.type = FWP_UINT16; ports.valueLow.uint16 = (UINT16)netgate_first_port(o->port); ports.valueHigh.uint16 = (UINT16)netgate_last_port(o->port);
    n = add_ranges(c, &vm, &FWPM_CONDITION_IP_REMOTE_ADDRESS, &from, 1);
    n += add_ranges(c + n, &pc, &FWPM_CONDITION_IP_LOCAL_ADDRESS, &gateway, 1);
    c[n].fieldKey = FWPM_CONDITION_IP_PROTOCOL; c[n].matchType = FWP_MATCH_EQUAL; c[n].conditionValue.type = FWP_UINT8; c[n++].conditionValue.uint8 = o->udp ? IPPROTO_UDP : IPPROTO_TCP;
    c[n].fieldKey = FWPM_CONDITION_IP_LOCAL_PORT; c[n].matchType = FWP_MATCH_RANGE; c[n].conditionValue.type = FWP_RANGE_TYPE; c[n++].conditionValue.rangeValue = &ports;
    c[n].fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE; c[n].matchType = FWP_MATCH_EQUAL; c[n].conditionValue.type = FWP_UINT64; c[n++].conditionValue.uint64 = luid;
    f.displayData.name = L"App Sandbox: one VM may use these ports of this PC";
    f.layerKey = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4; f.subLayerKey = SHIELD_SUBLAYER;
    f.weight.type = FWP_UINT8; f.weight.uint8 = 4; f.action.type = FWP_ACTION_PERMIT;
    f.numFilterConditions = n; f.filterCondition = c;
    return FwpmFilterAdd0(e, &f, NULL, NULL);
}

static int wanted_pc_access(PcOpen *want, int cap)
{
    int n = 0;
    AcquireSRWLockShared(&g_lock);
    for (int i = 0; i < g_applied_count; i++) for (int k = 0; k < MAX_SLOTS && n < cap; k++) {
        const Applied *a = &g_applied[i]; const Slot *s = &g_slots[k];
        if (a->ip != THIS_PC_MARKER || !a->allow || a->temporary || !s->used || !s->ready || s->inspect || s->vm != a->vm || !is_vm(s->ip)) continue;
        want[n].vm_ip = s->ip; want[n].port = a->port; want[n].udp = a->udp; want[n].into_vm = want[n].only_app_sandbox = FALSE; n++;
    }
    for (int i = 0; i < g_rule_count; i++) for (int k = 0; k < MAX_SLOTS && n < cap; k++) {
        const NetGateRule *r = &g_rules[i]; const Slot *s = &g_slots[k];
        if (!netgate_is_incoming(r->target) || !s->used || !s->ready || s->vm != r->vm || !is_vm(s->ip)) continue;
        want[n].vm_ip = s->ip; want[n].port = r->port; want[n].udp = r->udp; want[n].into_vm = TRUE; want[n].only_app_sandbox = is_from_network(r->target); n++;
    }
    ReleaseSRWLockShared(&g_lock);
    return n;
}

static void update_pc_access(BOOL vm_firewall_ok)
{
    static PcOpen want[NETGATE_MAX_RULES]; FWPM_SESSION0 session = {0}; HANDLE e = NULL; UINT64 luid = vm_luid(); DWORD r = 0; int n;
    n = vm_firewall_ok && luid ? wanted_pc_access(want, ARRAYSIZE(want)) : 0;
    if (n == g_pc_open_count && (!n || (luid == g_pc_luid && !memcmp(want, g_pc_open, n * sizeof(*want))))) return;
    if (n) {
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        r = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &e);
        if (r) e = NULL;
        else r = FwpmTransactionBegin0(e, 0);
        for (int i = 0; i < n && !r; i++) r = want[i].into_vm ? add_vm_filter(e, &want[i]) : add_pc_filter(e, &want[i], &luid);
        if (!r) r = FwpmTransactionCommit0(e);
        if (r && e) { FwpmEngineClose0(e); e = NULL; }
    }
    if (g_pc_engine) FwpmEngineClose0(g_pc_engine);
    g_pc_engine = e;
    if (r && g_pc_open_count >= 0) ui_log(L"Network: couldn't open ports between this PC and a VM (0x%08X).", r);
    g_pc_open_count = r ? -1 : n; g_pc_luid = luid;
    if (!r) memcpy(g_pc_open, want, n * sizeof(*want));
}

static void update_lan_access(BOOL vm_firewall_ok)
{
    static LanForward want[NETGATE_MAX_RULES]; int n = 0;
    AcquireSRWLockShared(&g_lock);
    for (int i = 0; i < g_rule_count && vm_firewall_ok; i++) for (int k = 0; k < MAX_SLOTS && is_from_network(g_rules[i].target); k++) {
        const Slot *s = &g_slots[k];
        if (!s->used || !s->ready || s->vm != g_rules[i].vm || !is_vm(s->ip)) continue;
        for (int p = 0; p < port_count(g_rules[i].port) && n < ARRAYSIZE(want); p++) {
            LanForward *f = &want[n++]; wchar_t same[NETGATE_DEVICES_TEXT];
            ZeroMemory(f, sizeof(*f));
            f->vm = s->vm; f->vm_ip = s->ip; f->vm_port = netgate_first_port(g_rules[i].port) + p; f->pc_port = g_rules[i].pc_port + p; f->udp = g_rules[i].udp;
            if (!read_and_tidy_devices(g_rules[i].devices, f->devices, &f->device_count, same)) n--;
        }
        break;
    }
    ReleaseSRWLockShared(&g_lock);
    if (net_lan_update(want, n)) changed();
}

static HRESULT set_up_slot(int slot)
{
    Applied *all; int n; HRESULT hr;
    if (!(slots_now(FALSE) & 1u << slot)) return S_OK;
    hr = fw_lock(1u << slot, CLEAR_THESE_SLOTS);
    if (FAILED(hr)) return hr;
    AcquireSRWLockExclusive(&g_lock);
    if (g_slots[slot].used) { g_slots[slot].ready = TRUE; g_slots[slot].open = OPEN_NONE; }
    WakeAllConditionVariable(&g_slot_ready);
    ReleaseSRWLockExclusive(&g_lock);
    hr = copy_applied(slot, &all, &n);
    if (FAILED(hr)) return hr;
    for (int i = 0; i < n && SUCCEEDED(hr); i++) hr = add_applied(slot, &all[i]);
    free(all);
    if (SUCCEEDED(hr)) hr = update_home_access(slot);
    return SUCCEEDED(hr) ? update_open(slot) : hr;
}

static HRESULT recheck_port(IWbemClassObject *o, void *context)
{
    wchar_t id[64], port[128], args[192]; HANDLE process, pipe; DWORD code = 0; (void)context;
    if (!get_text(o, L"VMCreatorId", id, 64) || creator_slot(id) < 0 || !get_text(o, L"PortName", port, 128)) return S_OK;
    swprintf_s(args, 192, L"/port %s /clear-port-flow-state", port);
    pipe = run_system_tool(L"vfpctrl.exe", args, &process);
    if (!pipe) { ui_log(L"Network: couldn't recheck open connections."); return S_OK; }
    if (WaitForSingleObject(process, 5000) != WAIT_OBJECT_0) TerminateProcess(process, 1);
    if (!GetExitCodeProcess(process, &code) || code) ui_log(L"Network: couldn't recheck open connections (%lu).", code);
    CloseHandle(pipe); CloseHandle(process);
    return S_OK;
}

static void recheck_open_connections(void)
{
    if (SUCCEEDED(wmi_open())) for_each(L"MSFT_NetFirewallHyperVPort", recheck_port, NULL);
}

static BOOL can_take_away_access(const Job *j)
{
    BOOL block = FALSE;
    if (j->type != JOB_ADD) return j->type != JOB_SLOT_FREE;
    AcquireSRWLockShared(&g_lock);
    for (int i = 0; i < g_applied_count; i++) if (g_applied[i].seq == j->target) block = !g_applied[i].allow;
    ReleaseSRWLockShared(&g_lock);
    return block;
}

static HRESULT run_job(const Job *j)
{
    HRESULT hr = wmi_open(); Applied a = {0}; UINT32 slots = slots_now(TRUE);
    if (FAILED(hr)) return hr;
    switch (j->type) {
    case JOB_SLOT: return set_up_slot(j->target);
    case JOB_SLOT_FREE: return slots_now(FALSE) & 1u << j->target ? S_OK : fw_clear_slot(j->target, L"");
    case JOB_PRUNE:
        hr = fw_delete(RULE_PREFIX, collect_stale);
        for (int i = 0; i < MAX_SLOTS && SUCCEEDED(hr); i++) if (slots & 1u << i) hr = update_home_access(i);
        return hr;
    case JOB_MODE:
        for (int i = 0; i < MAX_SLOTS && SUCCEEDED(hr); i++) if (slots & 1u << i) hr = update_open(i);
        return hr;
    case JOB_ADD:
        AcquireSRWLockShared(&g_lock);
        for (int i = 0; i < g_applied_count; i++) if (g_applied[i].seq == j->target) a = g_applied[i];
        ReleaseSRWLockShared(&g_lock);
        if (!a.seq) return S_OK;
        for (int i = 0; i < MAX_SLOTS && SUCCEEDED(hr); i++) if (slots & 1u << i && SUCCEEDED(hr = add_applied(i, &a)) && in_ranges(a.ip, HOME_NETS, ARRAYSIZE(HOME_NETS))) hr = update_home_access(i);
        if (FAILED(hr)) {
            AcquireSRWLockExclusive(&g_lock);
            for (int i = 0; i < g_applied_count; i++) if (g_applied[i].seq == a.seq) { g_applied[i] = g_applied[--g_applied_count]; break; }
            ReleaseSRWLockExclusive(&g_lock);
        }
        return hr;
    }
    return S_OK;
}

static void add_notice(NetGateStatus *s, const wchar_t *format, ...)
{
    va_list args; size_t used = wcslen(s->notice);
    if (used && used + 2 < ARRAYSIZE(s->notice)) { s->notice[used++] = L' '; s->notice[used] = 0; }
    va_start(args, format); _vsnwprintf_s(s->notice + used, ARRAYSIZE(s->notice) - used, _TRUNCATE, format, args); va_end(args);
}

static void add_rules_notice(NetGateStatus *s)
{
    wchar_t dir[MAX_PATH]; int unread; BOOL failed;
    AcquireSRWLockExclusive(&g_lock);
    if (g_save_failed) save_rules_locked();
    unread = g_rules_unread; failed = g_save_failed;
    ReleaseSRWLockExclusive(&g_lock);
    net_folder_get(dir, MAX_PATH);
    if (unread) add_notice(s, L"Your rules aren't loaded and changes won't be saved: %s %s.", dir, unread == RULES_NO_FOLDER ? L"isn't available" : L"has a rules file that can't be read");
    else if (failed) add_notice(s, L"Rules can't be saved in %s. You'll lose changes when App Sandbox closes.", dir);
}

static DWORD WINAPI worker_thread(void *unused)
{
    ULONGLONG next_beat = 0, no_ports_since = 0; BOOL fw_ok = FALSE, recheck = FALSE; int ports = 0; HRESULT fw_error = S_OK; (void)unused;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (;;) {
        Job *job; BOOL stop, poke, beat, more_jobs; ULONGLONG now = GetTickCount64();
        AcquireSRWLockExclusive(&g_lock);
        if (!g_jobs && !g_stop && !g_poke && !g_beat && now < next_beat) SleepConditionVariableSRW(&g_wake, &g_lock, (DWORD)(next_beat - now), 0);
        job = g_jobs;
        if (job) { g_jobs = job->next; if (!g_jobs) g_jobs_tail = NULL; }
        stop = g_stop; poke = g_poke; beat = g_beat; g_poke = g_beat = FALSE;
        ReleaseSRWLockExclusive(&g_lock);
        if (stop) { free(job); break; }
        if (job && fw_ok) {
            HRESULT hr = run_job(job);
            recheck |= can_take_away_access(job);
            if (FAILED(hr)) { ui_log(L"Network: firewall error 0x%08X.", hr); wmi_close(); fw_ok = FALSE; poke = TRUE; }
            update_pc_access(fw_ok);
        }
        if (job) {
            AcquireSRWLockExclusive(&g_lock);
            if (!fw_ok) g_firewall_failed = TRUE;
            g_jobs_finished++;
            more_jobs = g_jobs != NULL;
            WakeAllConditionVariable(&g_job_finished);
            ReleaseSRWLockExclusive(&g_lock);
            free(job);
            if (recheck && fw_ok && !more_jobs) { recheck_open_connections(); recheck = FALSE; }
        }
        now = GetTickCount64();
        poke |= now >= next_beat;
        if (poke || beat) {
            BOOL adapter = FALSE, suspect, ok, notify; UINT64 luid = 0, was = vm_luid(); DWORD shield = shield_ensure(&adapter, &luid); NetGateStatus s = {0}; ULONGLONG traffic = InterlockedCompareExchange64((LONG64 *)&g_vm_traffic, 0, 0);
            if (luid != was) {
                AcquireSRWLockExclusive(&g_lock); InterlockedExchange64(&g_vm_luid, (LONG64)luid); WakeAllConditionVariable(&g_net_wake); ReleaseSRWLockExclusive(&g_lock);
                if (!luid) stop_capture();
            }
            suspect = !ports && no_ports_since && traffic > no_ports_since + 3000;
            if (poke || !fw_ok || suspect) {
                HRESULT hr = fw_ok ? fw_check(slots_now(TRUE), &ports) : S_FALSE;
                if (hr != S_OK) {
                    if (fw_ok) ui_log(L"Network: something changed the VM firewall. Fixing it.");
                    if (FAILED(hr)) wmi_close();
                    UINT32 slots = slots_now(FALSE);
                    hr = fw_lock(slots, CLEAR_ALL_OUR_RULES);
                    if (SUCCEEDED(hr)) hr = fw_check(slots, &ports);
                    if (hr == S_OK) {
                        AcquireSRWLockExclusive(&g_lock);
                        for (int i = 0; i < MAX_SLOTS; i++) { g_slots[i].open = OPEN_NONE; if (g_slots[i].used && slots & 1u << i) g_slots[i].ready = TRUE; }
                        restore_locked(); g_firewall_failed = FALSE;
                        WakeAllConditionVariable(&g_slot_ready);
                        ReleaseSRWLockExclusive(&g_lock);
                    }
                    else wmi_close();
                }
                fw_ok = hr == S_OK; fw_error = hr;
                if (ports) no_ports_since = 0; else if (!no_ports_since) no_ports_since = now;
            }
            if (!fw_ok) swprintf_s(s.problem, 256, L"Couldn't set up the VM firewall (0x%08X).", fw_error);
            else if (shield) swprintf_s(s.problem, 256, L"Couldn't shield this PC from VMs (0x%08X).", shield);
            else if (suspect && !ports) wcscpy_s(s.problem, 256, L"A running VM isn't being filtered.");
            s.ok = !s.problem[0];
            add_rules_notice(&s);
            if (adapter && !g_drops_running) add_notice(&s, L"Can't show requests right now: %s. New connections stay blocked.", g_drops_error[0] ? g_drops_error : L"starting");
            else if (adapter && ports && !g_dns_running) add_notice(&s, L"Can't show site names right now.");
            AcquireSRWLockExclusive(&g_lock);
            s.mode = g_mode; ok = s.ok; notify = memcmp(&s, &g_status, sizeof(s)) != 0;
            if (notify && s.problem[0] && wcscmp(s.problem, g_status.problem)) { ReleaseSRWLockExclusive(&g_lock); ui_log(L"Network: NOT PROTECTED. %s", s.problem); AcquireSRWLockExclusive(&g_lock); }
            g_status = s;
            if (adapter) g_watch_adapter_until = 0;
            next_beat = GetTickCount64() + (!ok ? 3000 : GetTickCount64() < g_watch_adapter_until ? 500 : adapter ? 15000 : 60000);
            ReleaseSRWLockExclusive(&g_lock);
            if (ok) SetEvent(g_secure_event); else ResetEvent(g_secure_event);
            if (notify) changed();
        }
        update_pc_access(fw_ok);
        update_lan_access(fw_ok);
    }
    update_pc_access(FALSE);
    update_lan_access(FALSE);
    if (SUCCEEDED(wmi_open())) for (int i = 0; i < MAX_SLOTS; i++) if (slots_now(FALSE) & 1u << i) { fw_clear_slot(i, L"AllowAll"); fw_clear_slot(i, L"Tunnel"); fw_clear_slot(i, L"Rule-"); fw_clear_slot(i, L"Open-"); }
    recheck_open_connections();
    wmi_close();
    CoUninitialize();
    return 0;
}

ASB_API BOOL netgate_get_folder(wchar_t *out, size_t cap) { return net_folder_get(out, cap); }

ASB_API BOOL netgate_set_folder(const wchar_t *picked, wchar_t *problem, size_t cap)
{
    wchar_t dir[MAX_PATH], was[MAX_PATH], old_file[MAX_PATH], file[MAX_PATH], found[MAX_PATH], aside[MAX_PATH]; int unread; BOOL there, ok, moved = FALSE;
    if (!net_folder_prepare(picked, dir, problem, cap)) return FALSE;
    if (!net_folder_get(was, MAX_PATH)) was[0] = 0;
    AcquireSRWLockExclusive(&g_lock);
    unread = g_rules_unread;
    if (!unread && !_wcsicmp(dir, was)) { ReleaseSRWLockExclusive(&g_lock); return TRUE; }
    rules_path(old_file, MAX_PATH);
    net_folder_set(dir);
    rules_path(file, MAX_PATH); net_folder_file(L"network-rules.old.json", aside, MAX_PATH);
    there = GetFileAttributesW(file) != INVALID_FILE_ATTRIBUTES;
    if (!there) {
        net_folder_file(OLD_RULES, found, MAX_PATH);
        there = GetFileAttributesW(found) != INVALID_FILE_ATTRIBUTES;
        if (there) net_folder_file(L"network-rules.old.txt", aside, MAX_PATH);
    } else wcscpy_s(found, MAX_PATH, file);
    ok = net_folder_store();
    if (ok && there && (unread || (!g_rule_count && !g_vm_mode_count))) { ok = load_rules_locked() == RULES_LOADED; if (ok) { forget_steps_locked(); rebuild_locked(); } }
    else if (ok) {
        if (there) ok = moved = MoveFileExW(found, aside, MOVEFILE_REPLACE_EXISTING);
        ok = ok && write_rules_locked();
    }
    if (ok) { g_rules_unread = RULES_LOADED; g_save_failed = FALSE; if (!unread && _wcsicmp(old_file, file)) DeleteFileW(old_file); *wcsrchr(old_file, L'\\') = 0; move_copies_locked(old_file); }
    else {
        if (moved) MoveFileExW(aside, found, MOVEFILE_REPLACE_EXISTING);
        net_folder_set(was); net_folder_store();
    }
    ReleaseSRWLockExclusive(&g_lock);
    if (ok) { net_folder_get(dir, MAX_PATH); ui_log(L"Network: the save folder is now %s.", dir); wake_worker(FALSE); }
    else wcscpy_s(problem, cap, L"Couldn't use the rules file there.");
    changed();
    return ok;
}

BOOL netgate_vm_ip(UINT64 vm, UINT32 *ip)
{
    *ip = 0;
    AcquireSRWLockShared(&g_lock);
    for (int i = 0; i < MAX_SLOTS; i++) if (g_slots[i].used && g_slots[i].ready && g_slots[i].vm == vm) *ip = g_slots[i].ip;
    ReleaseSRWLockShared(&g_lock);
    return *ip != 0;
}

BOOL netgate_set_inspect(UINT64 vm, int tunnel_port)
{
    ULONGLONG now, until = GetTickCount64() + 20000; BOOL ok = FALSE;
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < MAX_SLOTS; i++) {
        Slot *s = &g_slots[i];
        if (!s->used || s->vm != vm) continue;
        s->inspect = tunnel_port; s->ready = FALSE;
        push_job(JOB_SLOT, i);
        while (!g_stop && s->used && s->vm == vm && !s->ready && (now = GetTickCount64()) < until)
            SleepConditionVariableSRW(&g_slot_ready, &g_lock, (DWORD)(until - now), 0);
        ok = s->vm == vm && s->ready;
        break;
    }
    ReleaseSRWLockExclusive(&g_lock);
    return ok;
}

int netgate_ask(UINT64 vm, UINT32 ip, int port, int vm_port, BOOL udp, const wchar_t *claimed_host)
{
    int mode = NETGATE_BLOCK; UINT32 from = 0; wchar_t address[16]; const wchar_t *site; BOOL allow = FALSE, host_allowed, block = is_local(ip);
    ip_text(ip, address);
    AcquireSRWLockShared(&g_lock);
    for (int i = 0; i < MAX_SLOTS; i++) if (g_slots[i].used && g_slots[i].vm == vm) { from = g_slots[i].ip; mode = slot_mode_locked(&g_slots[i]); }
    site = site_at_locked(vm, ip);
    for (int i = 0; i < g_rule_count; i++) {
        const NetGateRule *r = &g_rules[i];
        if (rule_matches(r, site, address, port, udp) && rule_covers_locked(r, vm)) { if (r->allow) allow = TRUE; else block = TRUE; }
    }
    for (int i = 0; i < g_applied_count; i++) {
        const Applied *e = &g_applied[i];
        if (e->vm != vm || e->ip != ip || !ports_include(e->port, port) || e->udp != udp || (only_for_allow_all(e) && mode != NETGATE_ALLOW_ALL)) continue;
        if (e->allow) allow = TRUE; else block = TRUE;
    }
    host_allowed = !claimed_host || name_allowed_locked(vm, claimed_host, address, port, udp);
    if (claimed_host && name_blocked_locked(vm, claimed_host, port, udp)) block = TRUE;
    if (host_allowed && !allow && answered_block(vm, site ? site : address, port, udp)) block = TRUE;
    ReleaseSRWLockShared(&g_lock);
    if (!from || block) return NETGATE_BLOCK;
    if (mode == NETGATE_ALLOW_ALL || (allow && host_allowed)) return NETGATE_ALLOW_ALL;
    if (!host_allowed && !valid_site(claimed_host)) return NETGATE_BLOCK;
    if (mode == NETGATE_ASK) ask_user(from, vm_port, ip, port, udp, host_allowed ? NULL : claimed_host);
    return mode;
}

void netgate_learn_name(UINT64 vm, const char *site, const UINT32 *ips, int count)
{
    wchar_t wide[254];
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, site, -1, wide, ARRAYSIZE(wide)) || !valid_site(wide)) return;
    if (count) remember_names(vm, wide, ips, count, NAMES_CLAIMED);
}

void netgate_notify(void) { changed(); }

static void WINAPI addresses_changed(void *context, MIB_UNICASTIPADDRESS_ROW *row, MIB_NOTIFICATION_TYPE type)
{
    (void)context; (void)row; (void)type;
    wake_worker(TRUE);
}

void netgate_start(const char *vm_network)
{
    WSADATA wsa;
    if (g_started) return;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    if (!set_vm_network(vm_network)) { ui_log(L"Network: \"%S\" isn't a valid VM network, so NAT won't work.", vm_network); return; }
    g_stop = FALSE; g_mode = NETGATE_ASK;
    g_names = calloc(MAX_NAMES, sizeof(*g_names));
    g_secure_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_pool = CreateThreadpool(NULL); g_group = CreateThreadpoolCleanupGroup();
    if (!g_names || !g_secure_event || !g_pool || !g_group) { ui_log(L"Network: out of memory, so NAT won't work."); return; }
    SetThreadpoolThreadMaximum(g_pool, 8);
    InitializeThreadpoolEnvironment(&g_env); SetThreadpoolCallbackPool(&g_env, g_pool); SetThreadpoolCallbackCleanupGroup(&g_env, g_group, NULL);
    net_folder_load();
    AcquireSRWLockExclusive(&g_lock); g_rules_unread = net_folder_ready() ? load_rules_locked() : RULES_NO_FOLDER; list_copies_locked(); ReleaseSRWLockExclusive(&g_lock);
    if (g_rules_unread) ui_log(L"Network: couldn't load the saved rules.");
    g_started = TRUE;
    g_worker = CreateThread(NULL, 0, worker_thread, NULL, 0, NULL);
    g_dns_thread = CreateThread(NULL, 0, gateway_traffic_thread, NULL, 0, NULL);
    g_drop_thread = CreateThread(NULL, 0, drop_thread, NULL, 0, NULL);
    g_lookup_thread = CreateThread(NULL, 0, lookup_thread, NULL, 0, NULL);
    if (NotifyUnicastIpAddressChange(AF_UNSPEC, addresses_changed, NULL, FALSE, &g_address_watch)) g_address_watch = NULL;
}

void netgate_stop(void)
{
    HANDLE threads[4]; DWORD n = 0;
    if (!g_started) return;
    netgate_set_callback(NULL, NULL);
    if (g_address_watch) { CancelMibChangeNotify2(g_address_watch); g_address_watch = NULL; }
    AcquireSRWLockExclusive(&g_lock);
    g_stop = TRUE;
    WakeAllConditionVariable(&g_wake); WakeAllConditionVariable(&g_net_wake); WakeAllConditionVariable(&g_slot_ready); WakeAllConditionVariable(&g_job_finished);
    ReleaseSRWLockExclusive(&g_lock);
    stop_capture();
    if (g_worker) threads[n++] = g_worker;
    if (g_dns_thread) threads[n++] = g_dns_thread;
    if (g_drop_thread) threads[n++] = g_drop_thread;
    if (g_lookup_thread) threads[n++] = g_lookup_thread;
    if (n && WaitForMultipleObjects(n, threads, TRUE, 15000) == WAIT_TIMEOUT) { ui_log(L"Network: the firewall took too long to stop."); return; }
    CloseThreadpoolCleanupGroupMembers(g_group, TRUE, NULL); CloseThreadpoolCleanupGroup(g_group); CloseThreadpool(g_pool);
    while (n) CloseHandle(threads[--n]);
    while (g_jobs) { Job *j = g_jobs; g_jobs = j->next; free(j); }
    g_jobs_tail = NULL; g_worker = g_dns_thread = g_drop_thread = g_lookup_thread = NULL; g_jobs_added = g_jobs_finished = 0; g_firewall_failed = FALSE;
    CloseHandle(g_secure_event); g_secure_event = NULL;
    free(g_names); g_names = NULL;
    g_name_count = g_applied_count = g_answer_count = g_waiting_count = g_rule_count = g_vm_mode_count = g_replaced_count = 0;
    g_copy_count = 0; forget_steps_locked();
    ZeroMemory(g_slots, sizeof(g_slots));
    g_poke = g_beat = g_save_failed = FALSE; g_vm_luid = 0;
    g_started = FALSE;
    WSACleanup();
}

BOOL netgate_wait_until_secure(void)
{
    if (!g_started) return FALSE;
    ResetEvent(g_secure_event);
    wake_worker(TRUE);
    return WaitForSingleObject(g_secure_event, 20000) == WAIT_OBJECT_0;
}

static int usual_or_next_free_slot_locked(UINT64 vm)
{
    for (int i = 0; i < MAX_SLOTS; i++) { int slot = (int)((vm + i) % MAX_SLOTS); if (!g_slots[slot].used) return slot; }
    return -1;
}

BOOL netgate_vm_starting(UINT64 vm, wchar_t creator[37])
{
    ULONGLONG now, until = GetTickCount64() + 20000; int slot; BOOL ready;
    if (!g_started) return FALSE;
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < MAX_SLOTS; i++) if (g_slots[i].used && g_slots[i].vm == vm) free_slot_locked(i);
    slot = usual_or_next_free_slot_locked(vm);
    if (slot < 0) { ReleaseSRWLockExclusive(&g_lock); return FALSE; }
    g_slots[slot].used = TRUE; g_slots[slot].vm = vm;
    apply_everything_locked();
    push_job(JOB_SLOT, slot);
    while (!g_stop && g_slots[slot].used && g_slots[slot].vm == vm && !g_slots[slot].ready && (now = GetTickCount64()) < until)
        SleepConditionVariableSRW(&g_slot_ready, &g_lock, (DWORD)(until - now), 0);
    ready = !g_stop && g_slots[slot].vm == vm && g_slots[slot].ready;
    if (!ready && g_slots[slot].vm == vm) free_slot_locked(slot);
    ReleaseSRWLockExclusive(&g_lock);
    creator_id(slot, creator);
    return ready;
}

void netgate_vm_address(UINT64 vm, const char *address)
{
    IN_ADDR a;
    if (inet_pton(AF_INET, address, &a) != 1) return;
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < MAX_SLOTS; i++) if (g_slots[i].used && g_slots[i].vm == vm) g_slots[i].ip = ntohl(a.s_addr);
    g_beat = TRUE; WakeConditionVariable(&g_wake);
    ReleaseSRWLockExclusive(&g_lock);
}

#define LATE_DROP_REPORT_MS 3000

void netgate_vm_stopped(UINT64 vm, const char *address)
{
    IN_ADDR a; UINT32 ip; int before;
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < MAX_SLOTS; i++) if (g_slots[i].used && g_slots[i].vm == vm) free_slot_locked(i);
    ReleaseSRWLockExclusive(&g_lock);
    if (inet_pton(AF_INET, address, &a) != 1) return;
    ip = ntohl(a.s_addr);
    AcquireSRWLockExclusive(&g_lock);
    g_stopped_ip = ip; g_ignore_late_drops_until = GetTickCount64() + LATE_DROP_REPORT_MS;
    before = g_waiting_count;
    for (int i = 0; i < g_waiting_count; ) {
        if (g_waiting[i].vm_ip == ip) memmove(&g_waiting[i], &g_waiting[i + 1], (--g_waiting_count - i) * sizeof(*g_waiting));
        else i++;
    }
    before -= g_waiting_count;
    ReleaseSRWLockExclusive(&g_lock);
    if (before) changed();
}

void netgate_network_created(void)
{
    AcquireSRWLockExclusive(&g_lock);
    g_watch_adapter_until = GetTickCount64() + 20000;
    ReleaseSRWLockExclusive(&g_lock);
    wake_worker(TRUE);
}

ASB_API void netgate_set_callback(NetGateCallback callback, void *context)
{
    AcquireSRWLockExclusive(&g_lock); g_callback = callback; g_callback_context = context; ReleaseSRWLockExclusive(&g_lock);
}

ASB_API void netgate_get_status(NetGateStatus *status)
{
    AcquireSRWLockShared(&g_lock); *status = g_status; status->mode = g_mode; ReleaseSRWLockShared(&g_lock);
}

ASB_API int netgate_get_requests(NetGateRequest *out, int capacity)
{
    int n;
    AcquireSRWLockShared(&g_lock);
    n = min(capacity, g_waiting_count);
    for (int i = 0; i < n; i++) out[i] = g_waiting[i].view;
    ReleaseSRWLockShared(&g_lock);
    return n;
}

ASB_API int netgate_get_rules(NetGateRule *out, int capacity)
{
    int n;
    AcquireSRWLockShared(&g_lock);
    n = min(capacity, g_rule_count);
    memcpy(out, g_rules, n * sizeof(*out));
    ReleaseSRWLockShared(&g_lock);
    return n;
}

static void answer_locked(const Waiting *w, BOOL allow)
{
    Answer *a = find_answer(w->view.vm, w->view.title, w->view.port, w->view.udp); SYSTEMTIME t;
    if (!a) {
        if (g_answer_count == MAX_ANSWERS) { remove_answer_locked(g_answers); drop_unanswered_locked(); }
        a = &g_answers[g_answer_count++];
        ZeroMemory(a, sizeof(*a));
        a->view.vm = w->view.vm; wcscpy_s(a->view.title, 256, w->view.title); a->view.port = w->view.port; a->view.udp = w->view.udp;
    }
    GetLocalTime(&t); swprintf_s(a->view.at, 12, L"%02d:%02d", t.wHour, t.wMinute);
    a->view.id = w->view.id; a->view.allow = allow; wcscpy_s(a->view.address, 16, w->view.address); wcscpy_s(a->view.app, 64, w->view.app);
    for (int i = 0; i < w->ip_count; i++) add_answer_ip(a, w->ips[i]);
    drop_unanswered_locked();
    apply_answer_locked(a);
}

ASB_API void netgate_decide(int id, BOOL allow, const wchar_t *remember)
{
    Waiting copy; Waiting *w; wchar_t ports[12];
    AcquireSRWLockExclusive(&g_lock);
    w = find_waiting(id);
    if (!w) { ReleaseSRWLockExclusive(&g_lock); return; }
    copy = *w;
    memmove(w, w + 1, (g_waiting + --g_waiting_count - w) * sizeof(*w));
    answer_locked(&copy, allow);
    ReleaseSRWLockExclusive(&g_lock);
    ports_text(copy.view.port, ports);
    ui_log(L"Network: %s %s: %s (%s %s)%s%s.", allow ? L"allowed" : L"blocked", remember ? L"always" : L"until App Sandbox closes", copy.view.title,
           copy.view.udp ? L"UDP" : L"TCP", ports, copy.view.app[0] ? L", app reported by the VM: " : L"", copy.view.app);
    if (remember) netgate_add_rule(copy.view.vm, remember, copy.view.port, copy.view.udp, allow);
    changed();
}

ASB_API void netgate_set_mode(int mode)
{
    if (mode < NETGATE_ASK || mode > NETGATE_BLOCK) return;
    AcquireSRWLockExclusive(&g_lock);
    g_mode = mode;
    drop_unasked_locked();
    push_job(JOB_MODE, 0);
    ReleaseSRWLockExclusive(&g_lock);
    ui_log(L"Network: %s", mode == NETGATE_ASK ? L"asking before new connections." : mode == NETGATE_ALLOW_ALL ?
           L"allowing all internet access until App Sandbox closes." : L"blocking new connections.");
    changed();
}

ASB_API void netgate_set_vm_mode(UINT64 vm, const wchar_t *name, int mode)
{
    if (!vm || mode < NETGATE_DEFAULT || mode > NETGATE_BLOCK) return;
    AcquireSRWLockExclusive(&g_lock);
    set_vm_mode_locked(vm, mode);
    save_rules_locked();
    drop_unasked_locked();
    push_job(JOB_MODE, 0);
    ReleaseSRWLockExclusive(&g_lock);
    ui_log(L"Network: \"%s\" %s", name, mode == NETGATE_ASK ? L"asks before new connections." : mode == NETGATE_ALLOW_ALL ?
           L"can use the whole internet." : mode == NETGATE_BLOCK ? L"can't make new connections." : L"uses the default.");
    changed();
}

ASB_API int netgate_get_vm_mode(UINT64 vm)
{
    int mode;
    AcquireSRWLockShared(&g_lock); mode = vm_mode_locked(vm); ReleaseSRWLockShared(&g_lock);
    return mode;
}

static int check_network_rule_locked(UINT64 vm, int port, BOOL udp, int pc_port, const wchar_t *devices)
{
    UINT32 ips[NETGATE_MAX_DEVICES]; int n, all = port_count(port); const int last = pc_port + all - 1; wchar_t same[NETGATE_DEVICES_TEXT];
    if (!read_and_tidy_devices(devices, ips, &n, same)) return LAN_RULE_BAD_DEVICES;
    if (last > 65535) return LAN_RULE_PAST_LAST_PORT;
    for (int i = 0; i < g_rule_count; i++) {
        const NetGateRule *r = &g_rules[i];
        if (!is_from_network(r->target) || (r->vm == vm && r->port == port && r->udp == udp)) continue;
        if (r->udp == udp && r->pc_port <= last && r->pc_port + port_count(r->port) > pc_port) return LAN_RULE_PORT_USED;
        all += port_count(r->port);
    }
    return all > NETGATE_LAN_PORTS ? LAN_RULE_TOO_MANY_PORTS : LAN_RULE_OK;
}

ASB_API int netgate_check_network_rule(UINT64 vm, int port, BOOL udp, int pc_port, const wchar_t *devices)
{
    int problem;
    AcquireSRWLockShared(&g_lock); problem = check_network_rule_locked(vm, port, !!udp, pc_port, devices); ReleaseSRWLockShared(&g_lock);
    return problem;
}

ASB_API int netgate_lan_range_state(UINT64 vm, int port, BOOL udp)
{
    int state = LAN_OPEN;
    for (int p = netgate_first_port(port); p <= netgate_last_port(port) && (state == LAN_OPEN || state == LAN_OPEN_ON_VPN_ONLY); p++) state = net_lan_state(vm, p, !!udp);
    return state;
}

ASB_API BOOL netgate_lan_address(BOOL vpn, wchar_t out[16]) { return net_lan_address(vpn, out); }
ASB_API int netgate_get_seen(NetGateSeen *out, int cap) { return net_lan_seen(out, cap); }
void net_lan_news(void) { changed(); }

static BOOL add_rule(UINT64 vm, const wchar_t *target, int port, BOOL udp, BOOL allow, int pc_port, const wchar_t *devices)
{
    UINT32 ips[NETGATE_MAX_DEVICES]; int device_count;
    NetGateRule r = {0}, *same; const NetGateRule *before; SYSTEMTIME t; BOOL replaced;
    if (wcslen(target) >= ARRAYSIZE(r.target)) return FALSE;
    wcscpy_s(r.target, ARRAYSIZE(r.target), target); _wcslwr_s(r.target, ARRAYSIZE(r.target));
    r.vm = vm; r.port = port; r.udp = !!udp; r.allow = !!allow;
    if (is_from_network(r.target)) { r.pc_port = pc_port; if (!read_and_tidy_devices(devices, ips, &device_count, r.devices)) return FALSE; }
    if (!valid_rule(&r)) return FALSE;
    GetLocalTime(&t);
    swprintf_s(r.added, ARRAYSIZE(r.added), L"%04d-%02d-%02d %02d:%02d", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute);
    AcquireSRWLockExclusive(&g_lock);
    before = same = find_rule_locked(vm, r.target, r.port, r.udp);
    if (!before) before = find_rule_locked(0, r.target, r.port, r.udp);
    if ((!same && g_rule_count == NETGATE_MAX_RULES) || (r.pc_port && check_network_rule_locked(vm, port, r.udp, r.pc_port, r.devices) != LAN_RULE_OK)) { ReleaseSRWLockExclusive(&g_lock); return FALSE; }
    replaced = before && before->allow != r.allow;
    if (same) wcscpy_s(r.description, ARRAYSIZE(r.description), same->description);
    if (!same) same = &g_rules[g_rule_count++];
    *same = r;
    save_rules_locked();
    for (int i = 0; i < g_answer_count; ) {
        const Answer *a = &g_answers[i];
        if (!rule_matches(&r, a->view.title, NULL, a->view.port, a->view.udp) || !rule_covers_locked(&r, a->view.vm)) { i++; continue; }
        if (a->view.allow != r.allow) replaced = TRUE;
        else for (int k = 0; k < a->ip_count; k++) apply_rule_to_locked(&r, a->ips[k]);
        remove_answer_locked(&g_answers[i]);
    }
    if (replaced) rebuild_locked();
    else { drop_unanswered_locked(); apply_rule_locked(&r); }
    if (netgate_is_incoming(r.target)) { g_beat = TRUE; WakeConditionVariable(&g_wake); }
    for (int i = 0; i < g_waiting_count; ) {
        const NetGateRequest *q = &g_waiting[i].view;
        if (rule_matches(&r, q->has_site ? q->title : NULL, q->address, q->port, q->udp) && rule_covers_locked(&r, q->vm)) memmove(&g_waiting[i], &g_waiting[i + 1], (--g_waiting_count - i) * sizeof(*g_waiting));
        else i++;
    }
    ReleaseSRWLockExclusive(&g_lock);
    changed();
    return TRUE;
}

ASB_API BOOL netgate_add_rule(UINT64 vm, const wchar_t *target, int port, BOOL udp, BOOL allow) { return add_rule(vm, target, port, udp, allow, netgate_first_port(port), L""); }
ASB_API BOOL netgate_add_network_rule(UINT64 vm, int port, BOOL udp, int pc_port, const wchar_t *devices) { return add_rule(vm, NETGATE_FROM_NETWORK, port, udp, TRUE, pc_port, devices); }

ASB_API BOOL netgate_describe_rule(UINT64 vm, const wchar_t *target, int port, BOOL udp, const wchar_t *description)
{
    NetGateRule *r; wchar_t text[NETGATE_DESCRIPTION];
    clean_text(description, text, ARRAYSIZE(text));
    AcquireSRWLockExclusive(&g_lock);
    r = find_rule_locked(vm, target, port, !!udp);
    if (r && wcscmp(r->description, text)) { wcscpy_s(r->description, ARRAYSIZE(r->description), text); save_rules_locked(); }
    ReleaseSRWLockExclusive(&g_lock);
    changed();
    return r != NULL;
}

static BOOL rule_is_under(const NetGateRule *r, const NetGateRule *whole_domain)
{
    return rule_matches(whole_domain, wcsncmp(r->target, L"*.", 2) ? r->target : r->target + 2, NULL, r->port, r->udp);
}

ASB_API BOOL netgate_combine_rules(UINT64 vm, const wchar_t *target, int port, BOOL udp, BOOL allow)
{
    NetGateRule whole = {0}, existing = {0}; int under = 0; BOOL opposite = FALSE, room;
    if (wcsncmp(target, L"*.", 2) || wcslen(target) >= ARRAYSIZE(whole.target)) return FALSE;
    wcscpy_s(whole.target, ARRAYSIZE(whole.target), target); whole.port = port; whole.udp = !!udp;
    AcquireSRWLockShared(&g_lock);
    for (int i = 0; i < g_rule_count; i++) {
        const NetGateRule *r = &g_rules[i]; const BOOL same = r->port == port && r->udp == whole.udp && !wcscmp(r->target, target);
        if (!same && !rule_is_under(r, &whole)) continue;
        if (r->allow != !!allow) opposite |= same || !allow || find_rule_locked(vm, r->target, port, whole.udp);
        else if (!same && r->vm == vm) under++;
        else if (r->vm == vm) existing = *r;
    }
    for (int i = 0; i < g_replaced_count; i++) if (was_replaced_by(&g_replaced[i], vm, target, port, whole.udp)) existing.port = 0;
    room = g_replaced_count + under < NETGATE_MAX_REPLACED;
    ReleaseSRWLockShared(&g_lock);
    if (opposite || !under || !room || !netgate_add_rule(vm, target, port, udp, allow)) return FALSE;
    AcquireSRWLockExclusive(&g_lock);
    if (existing.port) remember_replaced_locked(&existing, target);
    for (int i = 0; i < g_rule_count; ) {
        NetGateRule *r = &g_rules[i];
        if (r->vm != vm || r->allow != !!allow || !rule_is_under(r, &whole)) { i++; continue; }
        forget_replaced_locked(vm, r->target, port, whole.udp);
        remember_replaced_locked(r, target);
        remove_rule_locked(r);
    }
    save_rules_locked(); rebuild_locked();
    ReleaseSRWLockExclusive(&g_lock);
    changed();
    return TRUE;
}

ASB_API BOOL netgate_split_rule(UINT64 vm, const wchar_t *target, int port, BOOL udp)
{
    NetGateRule *combined; int adding = 0; BOOL allow, ok = FALSE;
    udp = !!udp;
    AcquireSRWLockExclusive(&g_lock);
    combined = find_rule_locked(vm, target, port, udp);
    for (int i = 0; i < g_replaced_count; i++) if (was_replaced_by(&g_replaced[i], vm, target, port, udp)) adding++;
    if (combined && adding && g_rule_count - 1 + adding <= NETGATE_MAX_RULES) {
        allow = combined->allow;
        remove_rule_locked(combined);
        for (int i = 0; i < g_replaced_count; i++) {
            NetGateRule r = g_replaced[i].rule;
            if (!was_replaced_by(&g_replaced[i], vm, target, port, udp) || find_rule_locked(vm, r.target, port, udp)) continue;
            r.allow = allow;
            g_rules[g_rule_count++] = r;
        }
        forget_replaced_locked(vm, target, port, udp);
        save_rules_locked(); rebuild_locked();
        ok = TRUE;
    }
    ReleaseSRWLockExclusive(&g_lock);
    changed();
    return ok;
}

ASB_API int netgate_get_replaced(NetGateReplaced *out, int capacity)
{
    int n;
    AcquireSRWLockShared(&g_lock);
    n = min(capacity, g_replaced_count);
    memcpy(out, g_replaced, n * sizeof(*out));
    ReleaseSRWLockShared(&g_lock);
    return n;
}

ASB_API BOOL netgate_move_rule(UINT64 vm, UINT64 to, const wchar_t *target, int port, BOOL udp, BOOL allow)
{
    const NetGateRule *from; NetGateRule *moved;
    if (netgate_is_incoming(target)) {
        BOOL ok;
        AcquireSRWLockExclusive(&g_lock);
        moved = find_rule_locked(vm, target, port, !!udp);
        ok = moved && to && to != vm && !find_rule_locked(to, target, port, !!udp);
        if (ok) { moved->vm = to; save_rules_locked(); rebuild_locked(); }
        ReleaseSRWLockExclusive(&g_lock);
        changed();
        return ok;
    }
    if (to == vm || !netgate_add_rule(to, target, port, udp, allow)) return FALSE;
    AcquireSRWLockExclusive(&g_lock);
    from = find_rule_locked(vm, target, port, !!udp); moved = find_rule_locked(to, target, port, !!udp);
    if (from && moved && from->description[0]) wcscpy_s(moved->description, ARRAYSIZE(moved->description), from->description);
    forget_replaced_locked(to, target, port, !!udp);
    for (int i = 0; i < g_replaced_count; i++) if (was_replaced_by(&g_replaced[i], vm, target, port, !!udp)) g_replaced[i].rule.vm = to;
    ReleaseSRWLockExclusive(&g_lock);
    netgate_remove_rule(vm, target, port, udp);
    return TRUE;
}

ASB_API void netgate_remove_rule(UINT64 vm, const wchar_t *target, int port, BOOL udp)
{
    NetGateRule *r;
    AcquireSRWLockExclusive(&g_lock);
    r = find_rule_locked(vm, target, port, !!udp);
    if (r) { remove_rule_locked(r); save_rules_locked(); rebuild_locked(); }
    ReleaseSRWLockExclusive(&g_lock);
    changed();
}

void netgate_vm_deleted(UINT64 vm)
{
    int modes, rules;
    if (!vm) return;
    AcquireSRWLockExclusive(&g_lock);
    modes = g_vm_mode_count; rules = g_rule_count;
    for (int i = 0; i < g_rule_count; ) if (g_rules[i].vm == vm) remove_rule_locked(&g_rules[i]); else i++;
    for (int i = 0; i < g_answer_count; ) if (g_answers[i].view.vm == vm) remove_answer_locked(&g_answers[i]); else i++;
    set_vm_mode_locked(vm, NETGATE_DEFAULT);
    if (modes != g_vm_mode_count || rules != g_rule_count) save_rules_locked();
    forget_steps_locked();
    drop_unanswered_locked();
    ReleaseSRWLockExclusive(&g_lock);
    changed();
}

ASB_API int netgate_get_answers(NetGateAnswer *out, int capacity)
{
    int n;
    AcquireSRWLockShared(&g_lock);
    n = min(capacity, g_answer_count);
    for (int i = 0; i < n; i++) out[i] = g_answers[g_answer_count - 1 - i].view;
    ReleaseSRWLockShared(&g_lock);
    return n;
}

ASB_API void netgate_change_answer(int id, int change)
{
    static const wchar_t *did[] = { L"forgot the answer for", L"allowed until App Sandbox closes:", L"blocked until App Sandbox closes:", L"saved the answer for" };
    NetGateAnswer v; Answer *a = NULL; wchar_t ports[12];
    if (change < ANSWER_FORGET || change > ANSWER_SAVE) return;
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < g_answer_count; i++) if (g_answers[i].view.id == id) a = &g_answers[i];
    if (!a) { ReleaseSRWLockExclusive(&g_lock); return; }
    v = a->view;
    if (change == ANSWER_FORGET) { remove_answer_locked(a); drop_unanswered_locked(); }
    else if (change != ANSWER_SAVE) { a->view.allow = change == ANSWER_ALLOW; drop_unanswered_locked(); apply_answer_locked(a); }
    ReleaseSRWLockExclusive(&g_lock);
    if (change == ANSWER_SAVE && !netgate_add_rule(v.vm, v.title, v.port, v.udp, v.allow)) return;
    ports_text(v.port, ports);
    ui_log(L"Network: %s %s (%s %s).", did[change], v.title, v.udp ? L"UDP" : L"TCP", ports);
    changed();
}

ASB_API void netgate_clear_session(void)
{
    AcquireSRWLockExclusive(&g_lock); g_answer_count = 0; drop_unanswered_locked(); ReleaseSRWLockExclusive(&g_lock);
    changed();
}
