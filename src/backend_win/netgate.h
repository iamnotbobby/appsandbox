#ifndef NETGATE_H
#define NETGATE_H

#include <windows.h>

#ifndef ASB_API
#ifdef ASB_BUILDING_DLL
#define ASB_API __declspec(dllexport)
#else
#define ASB_API __declspec(dllimport)
#endif
#endif

#define DEFINE_SHIELD_SUBLAYER DEFINE_GUID(SHIELD_SUBLAYER, 0x6b1d0c51,0x3a0e,0x4f6e,0x9b,0x51,0x47,0x4b,0x57,0x46,0x50,0x02)
#define NETGATE_CREATOR_PREFIX L"a5b0f1e0-5afe-4c0d-9a11-0c0de5a9db"
#define NETGATE_MAX_WAITING 100
#define NETGATE_MAX_RULES   512
#define NETGATE_MAX_REPLACED 1024
#define NETGATE_ANSWERS_SHOWN 300
#define NETGATE_DESCRIPTION 201
#define NETGATE_MAX_COPIES 50
#define NETGATE_COPY_NAME 61
#define NETGATE_MAX_DEVICES 8
#define NETGATE_DEVICES_TEXT 136
#define NETGATE_LAN_PORTS   500

/* A port below can also be a range, see netgate_ports(). */
static __inline int netgate_first_port(int port) { return port & 0xFFFF; }
static __inline int netgate_last_port(int port) { return (UINT32)port >> 16 ? (int)((UINT32)port >> 16) : port & 0xFFFF; }
/* 0: invalid */
static __inline int netgate_ports(int first, int last)
{
    if (first < 1 || first > 65535 || last < first || last > 65535) return 0;
    return first == last ? first : (int)((UINT32)last << 16 | (UINT32)first);
}

enum { LAN_CLOSED, LAN_OPEN, LAN_PORT_TAKEN, LAN_PUBLIC_NETWORK, LAN_FIREWALL_FAILED, LAN_OPEN_ON_VPN_ONLY };

enum { NETGATE_DEFAULT = -1, NETGATE_ASK, NETGATE_ALLOW_ALL, NETGATE_BLOCK };

typedef struct {
    int     id;
    UINT64  vm;
    wchar_t title[256];     /* the address if there's no name */
    wchar_t address[16];
    BOOL    has_site;
    int     confirmed;      /* -1 checking, 0 name and address don't match, 1 they do */
    BOOL    udp;
    int     port;
    wchar_t vm_address[16];
    wchar_t first_seen[12];
    /* The VM reports these, so they can be faked. */
    wchar_t app[64];
    wchar_t app_path[260];
    wchar_t app_about[128]; /* or the services in a svchost.exe */
    wchar_t app_parent[64];
} NetGateRequest;

typedef struct {
    UINT64  vm;             /* 0: all VMs. A VM's own rule overrides it. */
    wchar_t target[256];    /* site, *.site, IPv4 address or a NETGATE_ target. Home addresses and NETGATE_ targets need a vm. */
    int     port;
    BOOL    udp;
    BOOL    allow;
    int     pc_port;        /* NETGATE_FROM_NETWORK: first port on this PC */
    wchar_t devices[NETGATE_DEVICES_TEXT]; /* NETGATE_FROM_NETWORK: "192.168.1.20, 192.168.1.21", or empty for all */
    wchar_t added[20];
    wchar_t description[NETGATE_DESCRIPTION];
} NetGateRule;

typedef struct {
    NetGateRule rule;
    wchar_t by[256];
} NetGateReplaced;

typedef struct {
    int     id;
    UINT64  vm;
    wchar_t title[256];
    wchar_t address[16];
    int     port;
    BOOL    udp;
    BOOL    allow;
    wchar_t app[64];        /* from the VM, can be faked */
    wchar_t at[12];
} NetGateAnswer;

enum { CHANGE_RULE = 1, CHANGE_RULE_REMOVED, CHANGE_DESCRIPTION, CHANGE_MODE, CHANGE_ANSWER, CHANGE_COPY };

typedef struct {
    int     id;             /* 0: none */
    int     kind;
    UINT64  vm;
    wchar_t target[256];    /* or a copy's name */
    int     mode;           /* the new mode. NETGATE_DEFAULT: forgotten */
    int     more;
} NetGateChange;

typedef struct {
    wchar_t id[24];
    wchar_t name[NETGATE_COPY_NAME];
    wchar_t saved[20];
    int     rules;
} NetGateCopy;

enum { ANSWER_FORGET, ANSWER_ALLOW, ANSWER_BLOCK, ANSWER_SAVE };

typedef struct {
    BOOL    ok;
    int     mode;
    wchar_t problem[256];   /* empty when protected */
    wchar_t notice[512];
} NetGateStatus;

typedef void (*NetGateCallback)(void *context);

void netgate_start(const char *vm_network); /* like "192.168.42" */
BOOL netgate_is_vm_network(UINT32 ip);
void netgate_stop(void);
BOOL netgate_wait_until_secure(void);
void netgate_network_created(void);
BOOL netgate_vm_starting(UINT64 vm, wchar_t creator[37]);
void netgate_vm_address(UINT64 vm, const char *address);
void netgate_vm_stopped(UINT64 vm, const char *address);
void netgate_vm_deleted(UINT64 vm);

BOOL netgate_vm_ip(UINT64 vm, UINT32 *ip);
BOOL netgate_set_inspect(UINT64 vm, int tunnel_port);
int  netgate_ask(UINT64 vm, UINT32 ip, int port, int vm_port, BOOL udp, const wchar_t *claimed_host);
enum { REPLY_NONE, REPLY_UNCHANGED, REPLY_IF_NO_ADDRESSES, REPLY_ADDRESSES, REPLY_EMPTY };
int  netgate_answer_lookup(UINT32 vm_ip, const BYTE *reply, int len, UINT32 ips[64], int *count);
void netgate_learn_name(UINT64 vm, const char *site, const UINT32 *ips, int count);
void netgate_notify(void);

ASB_API void netgate_set_callback(NetGateCallback callback, void *context);
ASB_API void netgate_get_status(NetGateStatus *status);
ASB_API int  netgate_get_requests(NetGateRequest *out, int capacity);
ASB_API int  netgate_get_rules(NetGateRule *out, int capacity);
/* Only for the VM that asked. remember: the target to save it for, or NULL to forget it on exit. */
ASB_API void netgate_decide(int id, BOOL allow, const wchar_t *remember);
ASB_API void netgate_set_mode(int mode);
/* NETGATE_DEFAULT: follow netgate_set_mode(). */
ASB_API void netgate_set_vm_mode(UINT64 vm, const wchar_t *name, int mode);
ASB_API int  netgate_get_vm_mode(UINT64 vm);
/* Private, but not this PC or a VM. */
ASB_API BOOL netgate_is_home_address(const wchar_t *target);
/* Only at netgate_pc_address(). This PC's other addresses stay blocked. */
#define NETGATE_THIS_PC L"this-pc"
/* Connections into a VM. port is the VM's. Allow only, as the rest is blocked anyway. */
#define NETGATE_FROM_PC L"from-pc"
#define NETGATE_FROM_NETWORK L"from-network"
ASB_API BOOL netgate_is_incoming(const wchar_t *target);
ASB_API BOOL netgate_vm_port_refused(int port);
/* pc_port: first port on this PC. devices: "" for all. */
ASB_API BOOL netgate_add_network_rule(UINT64 vm, int port, BOOL udp, int pc_port, const wchar_t *devices);
enum { LAN_RULE_OK, LAN_RULE_BAD_DEVICES, LAN_RULE_TOO_MANY_PORTS, LAN_RULE_PAST_LAST_PORT, LAN_RULE_PORT_USED };
ASB_API int  netgate_check_network_rule(UINT64 vm, int port, BOOL udp, int pc_port, const wchar_t *devices);
ASB_API int  netgate_lan_range_state(UINT64 vm, int port, BOOL udp);
ASB_API BOOL netgate_lan_address(BOOL vpn, wchar_t out[16]);
/* A device that tried an open port, and how its last try went. */
typedef struct { UINT64 vm; int port; BOOL udp, refused; wchar_t address[16], time[6]; } NetGateSeen;
ASB_API int  netgate_get_seen(NetGateSeen *out, int cap);
ASB_API BOOL netgate_pc_port_refused(int port, BOOL udp);
/* These can't be rule targets. Use NETGATE_THIS_PC. */
ASB_API BOOL netgate_is_pc_address(const wchar_t *target);
ASB_API BOOL netgate_pc_address(wchar_t out[16]);
ASB_API BOOL netgate_add_rule(UINT64 vm, const wchar_t *target, int port, BOOL udp, BOOL allow);
ASB_API BOOL netgate_describe_rule(UINT64 vm, const wchar_t *target, int port, BOOL udp, const wchar_t *description);
/* Merges this VM's rules under target (*.site). FALSE: nothing changed, e.g. it would override an opposite rule. */
ASB_API BOOL netgate_combine_rules(UINT64 vm, const wchar_t *target, int port, BOOL udp, BOOL allow);
/* Undoes netgate_combine_rules(). FALSE: nothing to put back, or no room. */
ASB_API BOOL netgate_split_rule(UINT64 vm, const wchar_t *target, int port, BOOL udp);
ASB_API int  netgate_get_replaced(NetGateReplaced *out, int capacity);
ASB_API BOOL netgate_move_rule(UINT64 vm, UINT64 to, const wchar_t *target, int port, BOOL udp, BOOL allow);
ASB_API void netgate_remove_rule(UINT64 vm, const wchar_t *target, int port, BOOL udp);
ASB_API int  netgate_get_answers(NetGateAnswer *out, int capacity);
ASB_API void netgate_change_answer(int id, int change);
ASB_API void netgate_clear_session(void);
/* Changes between these two undo together. So do steps in a row with the same group, unless it's 0. */
ASB_API void netgate_step_begin(void);
ASB_API void netgate_step_end(int group);
ASB_API BOOL netgate_undo(BOOL redo);
ASB_API void netgate_get_steps(NetGateChange *undo, NetGateChange *redo);
ASB_API int  netgate_get_copies(NetGateCopy *out, int capacity);
ASB_API BOOL netgate_save_copy(const wchar_t *name, wchar_t *problem, size_t cap);
/* Skips rules for deleted VMs. */
ASB_API BOOL netgate_restore_copy(const wchar_t *id, BOOL (*vm_exists)(UINT64 vm), wchar_t *problem, size_t cap);
ASB_API BOOL netgate_delete_copy(const wchar_t *id, wchar_t *problem, size_t cap);
/* TRUE: the user picked it. */
ASB_API BOOL netgate_get_folder(wchar_t *out, size_t cap);
/* Moves the rules and copies there, but not captures. Loads the rules already there if we have none. picked: NULL for the default. */
ASB_API BOOL netgate_set_folder(const wchar_t *picked, wchar_t *problem, size_t cap);

#endif
