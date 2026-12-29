#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <windns.h>
#pragma warning(push)
#pragma warning(disable: 4201)
#include <netfw.h>
#pragma warning(pop)
#include <stdio.h>
#include "netgate.h"
#include "net_dns.h"
#include "ui.h"

#define MAX_QUERIES  256
#define MAX_REPLY    4096
#define ANSWER_TTL   10
#define TYPE_SVCB    64
#define TYPE_HTTPS   65
#define FIREWALL_RULE L"App Sandbox: name lookups from VMs"

typedef DNS_STATUS (WINAPI *QueryRawFn)(DNS_QUERY_RAW_REQUEST *, DNS_QUERY_RAW_CANCEL *);
typedef DNS_STATUS (WINAPI *CancelRawFn)(DNS_QUERY_RAW_CANCEL *);
typedef VOID (WINAPI *FreeRawFn)(DNS_QUERY_RAW_RESULT *);
typedef struct { DNS_QUERY_RAW_CANCEL cancel; volatile LONG used; SOCKET socket; SOCKADDR_IN from; int len, question_end; BYTE packet[512]; } Query;

static Query g_queries[MAX_QUERIES];
static volatile LONG g_running;
static QueryRawFn g_query; static CancelRawFn g_cancel; static FreeRawFn g_free;

BOOL net_dns_running(void) { return g_running != 0; }

int net_dns_question(const BYTE *packet, int len, int *type)
{
    int p = 12;
    if (len < 12 || packet[2] & 0xF8 || (packet[4] << 8 | packet[5]) != 1) return 0;
    while (p < len && packet[p]) { if (packet[p] > 63) return 0; p += packet[p] + 1; }
    if (p + 5 > len || p > 12 + 254) return 0;
    *type = packet[p + 1] << 8 | packet[p + 2];
    return p + 5;
}

static int skip_name(const BYTE *b, int len, int p)
{
    while (p < len && b[p] && b[p] < 64) p += b[p] + 1;
    if (p >= len || (b[p] && b[p] < 192)) return len;
    return p + (b[p] ? 2 : 1);
}

BOOL net_dns_without_addresses(const BYTE *reply, int len, int *len_without_additional)
{
    int records, p;
    if (len < 12 || (reply[4] << 8 | reply[5]) != 1) return FALSE;
    records = (reply[6] << 8 | reply[7]) + (reply[8] << 8 | reply[9]);
    p = skip_name(reply, len, 12) + 4;
    while (records-- && p < len) {
        int type;
        p = skip_name(reply, len, p);
        if (p + 10 > len) return FALSE;
        type = reply[p] << 8 | reply[p + 1];
        if (type == DNS_TYPE_A || type == TYPE_SVCB || type == TYPE_HTTPS) return FALSE;
        p += 10 + (reply[p + 8] << 8 | reply[p + 9]);
    }
    *len_without_additional = p;
    return records < 0 && p <= len;
}

int net_dns_build(const BYTE *query, int question_end, int rcode, const UINT32 *ips, int count, BYTE *out, int cap)
{
    int n = question_end;
    if (n + count * 16 > cap) return 0;
    memcpy(out, query, n);
    out[2] = (BYTE)(0x80 | (query[2] & 1)); out[3] = (BYTE)(0x80 | rcode);
    out[6] = (BYTE)(count >> 8); out[7] = (BYTE)count;
    ZeroMemory(out + 8, 4);
    for (int i = 0; i < count; i++) {
        const BYTE record[16] = { 0xC0, 12, 0, DNS_TYPE_A, 0, 1, 0, 0, 0, ANSWER_TTL, 0, 4, (BYTE)(ips[i] >> 24), (BYTE)(ips[i] >> 16), (BYTE)(ips[i] >> 8), (BYTE)ips[i] };
        memcpy(out + n, record, sizeof(record)); n += sizeof(record);
    }
    return n;
}

static void send_reply(const Query *q, const BYTE *reply, int len)
{
    if (len > 0) sendto(q->socket, (const char *)reply, len, 0, (const SOCKADDR *)&q->from, sizeof(q->from));
}

static void send_built(const Query *q, int rcode, const UINT32 *ips, int count)
{
    BYTE out[1400];
    send_reply(q, out, net_dns_build(q->packet, q->question_end, rcode, ips, count, out, sizeof(out)));
}

static void CALLBACK answered(void *context, DNS_QUERY_RAW_RESULT *result)
{
    Query *q = context; UINT32 ips[64]; int count = 0, len;
    if (!result || !result->queryRawResponse || result->queryRawResponseSize < 12 || result->queryRawResponseSize > MAX_REPLY) send_built(q, DNS_RCODE_SERVFAIL, NULL, 0);
    else {
        BYTE *reply = result->queryRawResponse;
        switch (netgate_answer_lookup(ntohl(q->from.sin_addr.s_addr), reply, result->queryRawResponseSize, ips, &count)) {
        case REPLY_UNCHANGED: reply[0] = q->packet[0]; reply[1] = q->packet[1]; send_reply(q, reply, result->queryRawResponseSize); break;
        case REPLY_IF_NO_ADDRESSES:
            if (!net_dns_without_addresses(reply, result->queryRawResponseSize, &len)) { send_built(q, DNS_RCODE_NOERROR, NULL, 0); break; }
            reply[0] = q->packet[0]; reply[1] = q->packet[1]; reply[10] = reply[11] = 0; send_reply(q, reply, len);
            break;
        case REPLY_ADDRESSES: send_built(q, DNS_RCODE_NOERROR, ips, count); break;
        case REPLY_EMPTY: send_built(q, DNS_RCODE_NOERROR, NULL, 0); break;
        }
    }
    if (result) g_free(result);
    InterlockedExchange(&q->used, FALSE);
}

static void ask_windows(Query *q)
{
    DNS_QUERY_RAW_REQUEST r = {0};
    r.version = DNS_QUERY_RAW_REQUEST_VERSION1; r.resultsVersion = DNS_QUERY_RAW_RESULTS_VERSION1;
    r.dnsQueryRaw = q->packet; r.dnsQueryRawSize = q->len; r.protocol = DNS_PROTOCOL_UDP;
    r.queryCompletionCallback = answered; r.queryContext = q; ZeroMemory(&q->cancel, sizeof(q->cancel));
    if (g_query(&r, &q->cancel) == DNS_REQUEST_PENDING) return;
    send_built(q, DNS_RCODE_SERVFAIL, NULL, 0);
    InterlockedExchange(&q->used, FALSE);
}

static const IID FW_POLICY = {0x98325047,0xC671,0x4174,{0x8D,0x81,0xDE,0xFC,0xD3,0xF0,0x31,0x86}};
static const IID FW_RULE = {0xAF230D27,0xBABA,0x4E42,{0xAC,0xED,0xF5,0x24,0xF2,0x2C,0xFC,0xE2}};

static HRESULT open_windows_firewall(BOOL open, UINT32 gateway)
{
    const IN_ADDR address = { .s_addr = htonl(gateway) }; wchar_t here[16], vms[20];
    INetFwPolicy2 *policy = NULL; INetFwRules *rules = NULL; INetFwRule *rule = NULL; CLSID id; wchar_t exe[MAX_PATH]; HRESULT hr;
    BSTR name = SysAllocString(FIREWALL_RULE), text;
    hr = CLSIDFromProgID(L"HNetCfg.FwPolicy2", &id);
    if (SUCCEEDED(hr)) hr = CoCreateInstance(&id, NULL, CLSCTX_INPROC_SERVER, &FW_POLICY, (void **)&policy);
    if (SUCCEEDED(hr)) hr = INetFwPolicy2_get_Rules(policy, &rules);
    if (SUCCEEDED(hr)) INetFwRules_Remove(rules, name);
    if (SUCCEEDED(hr) && open) {
        hr = CLSIDFromProgID(L"HNetCfg.FWRule", &id);
        if (SUCCEEDED(hr)) hr = CoCreateInstance(&id, NULL, CLSCTX_INPROC_SERVER, &FW_RULE, (void **)&rule);
        if (SUCCEEDED(hr)) hr = INetFwRule_put_Name(rule, name);
        if (SUCCEEDED(hr)) hr = INetFwRule_put_Protocol(rule, NET_FW_IP_PROTOCOL_UDP);
#define PUT(property, value) if (SUCCEEDED(hr)) { text = SysAllocString(value); hr = INetFwRule_put_##property(rule, text); SysFreeString(text); }
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        InetNtopW(AF_INET, &address, here, ARRAYSIZE(here)); swprintf_s(vms, ARRAYSIZE(vms), L"%s/24", here);
        PUT(ApplicationName, exe)
        PUT(LocalPorts, L"53")
        PUT(LocalAddresses, here)
        PUT(RemoteAddresses, vms)
#undef PUT
        if (SUCCEEDED(hr)) hr = INetFwRule_put_Direction(rule, NET_FW_RULE_DIR_IN);
        if (SUCCEEDED(hr)) hr = INetFwRule_put_Action(rule, NET_FW_ACTION_ALLOW);
        if (SUCCEEDED(hr)) hr = INetFwRule_put_Profiles(rule, NET_FW_PROFILE2_ALL);
        if (SUCCEEDED(hr)) hr = INetFwRule_put_Enabled(rule, VARIANT_TRUE);
        if (SUCCEEDED(hr)) hr = INetFwRules_Add(rules, rule);
    }
    if (rule) INetFwRule_Release(rule);
    if (rules) INetFwRules_Release(rules);
    if (policy) INetFwPolicy2_Release(policy);
    SysFreeString(name);
    return hr;
}

static BOOL load_functions(void)
{
    HMODULE dns = GetModuleHandleW(L"dnsapi.dll");
    if (!dns) dns = LoadLibraryExW(L"dnsapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!dns) return FALSE;
    g_query = (QueryRawFn)GetProcAddress(dns, "DnsQueryRaw"); g_cancel = (CancelRawFn)GetProcAddress(dns, "DnsCancelQueryRaw"); g_free = (FreeRawFn)GetProcAddress(dns, "DnsQueryRawResultFree");
    return g_query && g_cancel && g_free;
}

static void finish_queries(void)
{
    for (int i = 0; i < MAX_QUERIES; i++) if (g_queries[i].used) g_cancel(&g_queries[i].cancel);
    for (int i = 0; i < MAX_QUERIES; i++) while (g_queries[i].used) Sleep(20);
}

static void answer_queries(SOCKET s, BOOL (*keep_going)(const void *), const void *context)
{
    while (keep_going(context)) {
        Query *q = NULL; BYTE spare[512]; SOCKADDR_IN from; int size = sizeof(from), n, end, type;
        n = recvfrom(s, (char *)spare, sizeof(spare), 0, (SOCKADDR *)&from, &size);
        if (n < 0) { if (WSAGetLastError() == WSAETIMEDOUT || WSAGetLastError() == WSAEMSGSIZE) continue; break; }
        end = net_dns_question(spare, n, &type);
        for (int i = 0; end && i < MAX_QUERIES && !q; i++) if (!InterlockedCompareExchange(&g_queries[i].used, TRUE, FALSE)) q = &g_queries[i];
        if (!q) continue;
        q->socket = s; q->from = from; q->len = n; q->question_end = end; memcpy(q->packet, spare, n);
        if (type != TYPE_SVCB && type != TYPE_HTTPS) { ask_windows(q); continue; }
        /* These also carry addresses. Programs fall back to a normal lookup without them. */
        send_built(q, DNS_RCODE_NOERROR, NULL, 0);
        InterlockedExchange(&q->used, FALSE);
    }
}

void net_dns_serve(UINT32 gateway, BOOL (*keep_going)(const void *), const void *context)
{
    static BOOL reported; SOCKADDR_IN a = {0}; DWORD wait = 500, got; BOOL off = FALSE; HRESULT hr = E_NOTIMPL; SOCKET s = INVALID_SOCKET;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (load_functions()) hr = open_windows_firewall(TRUE, gateway);
    if (SUCCEEDED(hr)) {
        s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(gateway); a.sin_port = htons(53);
        if (s == INVALID_SOCKET || bind(s, (SOCKADDR *)&a, sizeof(a))) hr = HRESULT_FROM_WIN32(WSAGetLastError());
    }
    if (SUCCEEDED(hr)) {
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&wait, sizeof(wait));
        WSAIoctl(s, SIO_UDP_CONNRESET, &off, sizeof(off), NULL, 0, &got, NULL, NULL);
        g_running = TRUE; reported = FALSE;
        answer_queries(s, keep_going, context);
        g_running = FALSE;
        finish_queries();
    }
    else if (!reported) { reported = TRUE; ui_log(L"Network: Windows is answering VM name lookups (0x%08X), so sites that share an address can't be told apart.", hr); }
    if (s != INVALID_SOCKET) closesocket(s);
    open_windows_firewall(FALSE, gateway);
    CoUninitialize();
}
