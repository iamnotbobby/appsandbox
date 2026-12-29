#define COBJMACROS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include "net_ui.h"
#include "net_popup.h"
#include <shobjidl.h>
#include <urlmon.h>
#include "netgate.h"
#include "inspect.h"
#include "asb_core.h"
#include "webview2_bridge.h"

#pragma comment(lib, "urlmon.lib")

static HWND g_hwnd;
static LONG g_posted;
static BOOL g_popups = TRUE, g_captures;
static BOOL g_menu_open;
static UINT64 g_menu_vm;
static POINT g_menu_at;
#define SETTINGS_KEY L"Software\\AppSandbox"
#define POPUPS_VALUE L"ShowNetworkPrompts"
#define CAPTURES_VALUE L"SaveInspectCaptures"

static void netgate_changed(void *context)
{
    (void)context;
    if (!InterlockedExchange(&g_posted, 1) && !PostMessageW(g_hwnd, WM_NETGATE_CHANGED, 0, 0))
        InterlockedExchange(&g_posted, 0);
}

void net_ui_init(HWND hwnd)
{
    DWORD on, size = sizeof(on);
    g_hwnd = hwnd;
    if (!RegGetValueW(HKEY_CURRENT_USER, SETTINGS_KEY, POPUPS_VALUE, RRF_RT_REG_DWORD, NULL, &on, &size)) g_popups = on != 0;
    size = sizeof(on);
    if (!RegGetValueW(HKEY_CURRENT_USER, SETTINGS_KEY, CAPTURES_VALUE, RRF_RT_REG_DWORD, NULL, &on, &size)) g_captures = on != 0;
    net_popup_enable(g_popups);
    netgate_set_callback(netgate_changed, NULL);
}

void net_ui_destroy(void)
{
    netgate_set_callback(NULL, NULL);
    net_popup_destroy();
}

static void add_vm_id(JsonBuilder *jb, UINT64 vm)
{
    wchar_t id[ASB_VM_ID_TEXT_SIZE] = L"";
    if (vm) asb_vm_id_format_w(vm, id);
    jb_string(jb, L"vm", id);
}

static void add_ports(JsonBuilder *jb, int port)
{
    jb_int(jb, L"port", netgate_first_port(port));
    if (netgate_last_port(port) != netgate_first_port(port)) jb_int(jb, L"portTo", netgate_last_port(port));
}

static void add_seen(JsonBuilder *jb, const NetGateRule *r, const NetGateSeen *seen, int count)
{
    int n = 0;
    jb_array_begin(jb, L"tried");
    for (int i = 0; i < count && n < 10; i++) {
        BOOL known = FALSE;
        if (seen[i].vm != r->vm || seen[i].udp != r->udp || seen[i].port < netgate_first_port(r->port) || seen[i].port > netgate_last_port(r->port)) continue;
        for (int k = 0; k < i; k++) known |= seen[k].vm == r->vm && seen[k].udp == r->udp && seen[k].port >= netgate_first_port(r->port) && seen[k].port <= netgate_last_port(r->port) && !wcscmp(seen[k].address, seen[i].address);
        if (known) continue;
        if (n++) jb_append(jb, L",");
        jb_object_begin(jb);
        jb_string(jb, L"address", seen[i].address);
        jb_string(jb, L"time", seen[i].time);
        jb_bool(jb, L"refused", seen[i].refused);
        jb_object_end(jb);
    }
    jb_array_end(jb);
}

static const wchar_t *lan_rule_problem(int problem)
{
    return problem == LAN_RULE_BAD_DEVICES ? L"devices" : problem == LAN_RULE_TOO_MANY_PORTS ? L"manyPorts" : problem == LAN_RULE_PAST_LAST_PORT ? L"lastPort" : problem == LAN_RULE_PORT_USED ? L"usedPort" : L"";
}

static void add_domain(JsonBuilder *jb, const wchar_t *target)
{
    wchar_t url[ARRAYSIZE(((NetGateRule *)0)->target) + 16]; IUri *uri = NULL; BSTR domain = NULL;
    swprintf_s(url, ARRAYSIZE(url), L"https://%s/", wcsncmp(target, L"*.", 2) ? target : target + 2);
    if (SUCCEEDED(CreateUri(url, Uri_CREATE_CANONICALIZE, 0, &uri))) { IUri_GetDomain(uri, &domain); IUri_Release(uri); }
    jb_string(jb, L"domain", domain ? domain : L"");
    SysFreeString(domain);
}

static BOOL read_vm_id(const wchar_t *json, const wchar_t *key, UINT64 *vm)
{
    wchar_t id[ASB_VM_ID_TEXT_SIZE];
    *vm = 0;
    if (!json_get_string(json, key, id, ARRAYSIZE(id))) return FALSE;
    return !id[0] || (*vm = asb_vm_id_parse_w(id)) != 0;
}

static void add_step(JsonBuilder *jb, const wchar_t *key, const NetGateChange *c)
{
    if (!c->id) return;
    jb_append(jb, L",\""); jb_append(jb, key); jb_append(jb, L"\":");
    jb_object_begin(jb);
    jb_int(jb, L"id", c->id);
    jb_int(jb, L"kind", c->kind);
    add_vm_id(jb, c->vm);
    jb_string(jb, L"target", c->target);
    jb_int(jb, L"mode", c->mode);
    jb_int(jb, L"more", c->more);
    jb_object_end(jb);
}

void net_ui_send_state(void)
{
    static NetGateCopy copies[NETGATE_MAX_COPIES]; NetGateChange undo, redo;
    static NetGateRequest requests[NETGATE_MAX_WAITING];
    static NetGateRule rules[NETGATE_MAX_RULES];
    static NetGateReplaced replaced[NETGATE_MAX_REPLACED];
    static NetGateAnswer answers[NETGATE_ANSWERS_SHOWN];
    const size_t cap = 1024 * 1024;
    wchar_t *buf = (wchar_t *)malloc(cap * sizeof(wchar_t));
    NetGateStatus status;
    wchar_t folder[MAX_PATH];
    JsonBuilder jb;
    int n, unfiltered = 0; wchar_t pc_address[16] = L"", lan_address[16] = L"", vpn_address[16] = L""; static NetGateSeen seen[64]; int seen_count = 0;
    if (!buf) return;
    netgate_get_status(&status);
    for (int i = 0; i < asb_vm_count(); i++) {
        VmInstance *vm = asb_vm_instance(asb_vm_get(i));
        if (vm && vm->running && (vm->network_mode == NET_EXTERNAL || vm->network_mode == NET_INTERNAL)) unfiltered++;
    }
    jb_init(&jb, buf, cap);
    jb_object_begin(&jb);
    jb_string(&jb, L"type", L"network");
    jb_bool(&jb, L"ok", status.ok);
    jb_int(&jb, L"mode", status.mode);
    jb_int(&jb, L"unfiltered", unfiltered);
    jb_bool(&jb, L"popups", g_popups);
    jb_bool(&jb, L"captures", g_captures);
    jb_int(&jb, L"savedCaptures", inspect_captures(FALSE));
    jb_bool(&jb, L"folderPicked", netgate_get_folder(folder, MAX_PATH));
    jb_string(&jb, L"folder", folder);
    jb_string(&jb, L"problem", status.problem);
    jb_string(&jb, L"notice", status.notice);
    n = netgate_get_requests(requests, ARRAYSIZE(requests));
    jb_array_begin(&jb, L"waiting");
    for (int i = 0; i < n; i++) {
        wchar_t vm_name[128], note[128]; BOOL warn = net_popup_verdict(&requests[i], note, ARRAYSIZE(note));
        net_ui_vm_name(requests[i].vm_address, vm_name, ARRAYSIZE(vm_name));
        if (i) jb_append(&jb, L",");
        jb_object_begin(&jb);
        jb_int(&jb, L"id", requests[i].id);
        jb_string(&jb, L"title", requests[i].title);
        jb_string(&jb, L"address", requests[i].address);
        jb_bool(&jb, L"udp", requests[i].udp);
        add_ports(&jb, requests[i].port);
        jb_string(&jb, L"app", requests[i].app);
        jb_string(&jb, L"about", requests[i].app_about);
        jb_string(&jb, L"path", requests[i].app_path);
        jb_string(&jb, L"parent", requests[i].app_parent);
        jb_string(&jb, L"seen", requests[i].first_seen);
        jb_string(&jb, L"vm", vm_name);
        jb_string(&jb, L"note", note);
        jb_bool(&jb, L"warn", warn);
        jb_object_end(&jb);
    }
    jb_array_end(&jb);
    jb_array_begin(&jb, L"vms");
    for (int i = 0, first = 1; i < asb_vm_count(); i++) {
        VmInstance *vm = asb_vm_instance(asb_vm_get(i));
        wchar_t id[ASB_VM_ID_TEXT_SIZE], vm_address[32]; InspectStatus inspect;
        if (!vm || vm->is_template || vm->network_mode != NET_NAT) continue;
        if (!first) jb_append(&jb, L",");
        first = 0;
        asb_vm_id_format_w(vm->unique_id, id);
        swprintf_s(vm_address, ARRAYSIZE(vm_address), L"%S", vm->running ? vm->nat_ip : "");
        inspect_get_status(vm->unique_id, &inspect);
        jb_object_begin(&jb);
        jb_string(&jb, L"id", id);
        jb_string(&jb, L"name", vm->name);
        jb_bool(&jb, L"running", vm->running);
        jb_string(&jb, L"address", vm_address);
        jb_int(&jb, L"mode", netgate_get_vm_mode(vm->unique_id));
        jb_bool(&jb, L"canInspect", inspect.state == INSPECT_OFF && vm->running && !_wcsicmp(vm->os_type, L"Windows"));
        jb_int(&jb, L"inspect", inspect.state);
        jb_string(&jb, L"inspectProblem", inspect.problem);
        jb_bool(&jb, L"inspectSetup", inspect.setup[0] != 0);
        jb_object_end(&jb);
    }
    jb_array_end(&jb);
    n = netgate_get_rules(rules, ARRAYSIZE(rules));
    for (int i = 0; i < n; i++) if (!wcscmp(rules[i].target, NETGATE_THIS_PC)) { netgate_pc_address(pc_address); break; }
    jb_string(&jb, L"pcAddress", pc_address);
    for (int i = 0; i < n; i++) if (!wcscmp(rules[i].target, NETGATE_FROM_NETWORK)) {
        netgate_lan_address(FALSE, lan_address); netgate_lan_address(TRUE, vpn_address);
        seen_count = netgate_get_seen(seen, ARRAYSIZE(seen));
        break;
    }
    jb_string(&jb, L"lanAddress", lan_address);
    jb_string(&jb, L"vpnAddress", vpn_address);
    jb_array_begin(&jb, L"rules");
    for (int i = 0; i < n; i++) {
        if (i) jb_append(&jb, L",");
        jb_object_begin(&jb);
        jb_string(&jb, L"target", rules[i].target);
        add_vm_id(&jb, rules[i].vm);
        add_ports(&jb, rules[i].port);
        jb_bool(&jb, L"udp", rules[i].udp);
        jb_bool(&jb, L"allow", rules[i].allow);
        jb_string(&jb, L"added", rules[i].added);
        jb_string(&jb, L"description", rules[i].description);
        add_domain(&jb, rules[i].target);
        jb_bool(&jb, L"home", netgate_is_home_address(rules[i].target));
        jb_bool(&jb, L"pc", !wcscmp(rules[i].target, NETGATE_THIS_PC));
        jb_bool(&jb, L"incoming", netgate_is_incoming(rules[i].target));
        if (rules[i].pc_port) { jb_int(&jb, L"pcPort", rules[i].pc_port); jb_string(&jb, L"devices", rules[i].devices); jb_int(&jb, L"lanState", netgate_lan_range_state(rules[i].vm, rules[i].port, rules[i].udp)); add_seen(&jb, &rules[i], seen, seen_count); }
        jb_object_end(&jb);
    }
    jb_array_end(&jb);
    n = netgate_get_replaced(replaced, ARRAYSIZE(replaced));
    jb_array_begin(&jb, L"replaced");
    for (int i = 0; i < n; i++) {
        if (i) jb_append(&jb, L",");
        jb_object_begin(&jb);
        jb_string(&jb, L"target", replaced[i].rule.target);
        jb_string(&jb, L"by", replaced[i].by);
        add_vm_id(&jb, replaced[i].rule.vm);
        add_ports(&jb, replaced[i].rule.port);
        jb_bool(&jb, L"udp", replaced[i].rule.udp);
        jb_object_end(&jb);
    }
    jb_array_end(&jb);
    n = netgate_get_answers(answers, ARRAYSIZE(answers));
    jb_array_begin(&jb, L"answers");
    for (int i = 0; i < n; i++) {
        if (i) jb_append(&jb, L",");
        jb_object_begin(&jb);
        jb_int(&jb, L"id", answers[i].id);
        add_vm_id(&jb, answers[i].vm);
        jb_string(&jb, L"title", answers[i].title);
        jb_string(&jb, L"address", answers[i].address);
        add_ports(&jb, answers[i].port);
        jb_bool(&jb, L"udp", answers[i].udp);
        jb_bool(&jb, L"allow", answers[i].allow);
        jb_string(&jb, L"app", answers[i].app);
        jb_string(&jb, L"at", answers[i].at);
        jb_object_end(&jb);
    }
    jb_array_end(&jb);
    n = netgate_get_copies(copies, ARRAYSIZE(copies));
    jb_array_begin(&jb, L"copies");
    for (int i = 0; i < n; i++) {
        if (i) jb_append(&jb, L",");
        jb_object_begin(&jb);
        jb_string(&jb, L"id", copies[i].id);
        jb_string(&jb, L"name", copies[i].name);
        jb_string(&jb, L"saved", copies[i].saved);
        jb_int(&jb, L"rules", copies[i].rules);
        jb_object_end(&jb);
    }
    jb_array_end(&jb);
    netgate_get_steps(&undo, &redo);
    add_step(&jb, L"undo", &undo);
    add_step(&jb, L"redo", &redo);
    jb_object_end(&jb);
    webview2_post(buf);
    free(buf);
}

void net_ui_vm_name(const wchar_t *address, wchar_t *name, size_t cap)
{
    wcscpy_s(name, cap, L"A VM");
    for (int i = 0; i < asb_vm_count(); i++) {
        VmInstance *vm = asb_vm_instance(asb_vm_get(i));
        wchar_t ip[32];
        if (!vm || !vm->running) continue;
        swprintf_s(ip, ARRAYSIZE(ip), L"%S", vm->nat_ip);
        if (!wcscmp(ip, address)) { wcsncpy_s(name, cap, vm->name, _TRUNCATE); return; }
    }
}

static BOOL inspecting(UINT64 vm);

void net_ui_refresh(void)
{
    InterlockedExchange(&g_posted, 0);
    if (g_menu_open && !inspecting(g_menu_vm)) EndMenu();
    net_popup_refresh(GetModuleHandleW(NULL));
    net_ui_send_state();
}

static void open_without_admin(const wchar_t *what)
{
    wchar_t explorer[MAX_PATH], quoted[MAX_PATH + 2];
    if (!GetWindowsDirectoryW(explorer, MAX_PATH - 20)) return;
    wcscat_s(explorer, MAX_PATH, L"\\explorer.exe"); swprintf_s(quoted, ARRAYSIZE(quoted), L"\"%s\"", what);
    ShellExecuteW(NULL, NULL, explorer, quoted, NULL, SW_SHOWNORMAL);
}

static void send_copy_result(const wchar_t *done, const wchar_t *problem)
{
    wchar_t message[1024]; JsonBuilder jb;
    jb_init(&jb, message, ARRAYSIZE(message));
    jb_object_begin(&jb); jb_string(&jb, L"type", L"networkCopyResult"); jb_string(&jb, L"done", done); jb_string(&jb, L"problem", problem); jb_object_end(&jb);
    webview2_post(message);
}

static BOOL vm_exists(UINT64 vm) { return asb_find_vm_by_id(vm) != NULL; }

static void send_folder_result(const wchar_t *problem)
{
    wchar_t message[1024]; JsonBuilder jb;
    jb_init(&jb, message, ARRAYSIZE(message));
    jb_object_begin(&jb); jb_string(&jb, L"type", L"networkFolderResult"); jb_string(&jb, L"problem", problem); jb_object_end(&jb);
    webview2_post(message);
}

static void use_folder(const wchar_t *picked)
{
    wchar_t problem[256] = L"";
    netgate_set_folder(picked, problem, ARRAYSIZE(problem));
    send_folder_result(problem);
}

static void CALLBACK pick_folder(HWND hwnd, UINT msg, UINT_PTR timer, DWORD now)
{
    static BOOL open; IFileOpenDialog *d; IShellItem *item; wchar_t *path; DWORD options;
    (void)hwnd; (void)msg; (void)now;
    KillTimer(NULL, timer);
    if (open || FAILED(CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&d))) return;
    open = TRUE;
    IFileOpenDialog_GetOptions(d, &options);
    IFileOpenDialog_SetOptions(d, options | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
    IFileOpenDialog_SetTitle(d, L"Pick a folder for rules and saved traffic");
    if (SUCCEEDED(IFileOpenDialog_Show(d, g_hwnd)) && SUCCEEDED(IFileOpenDialog_GetResult(d, &item))) {
        if (SUCCEEDED(IShellItem_GetDisplayName(item, SIGDN_FILESYSPATH, &path))) { if (!inspect_any_running()) use_folder(path); CoTaskMemFree(path); }
        IShellItem_Release(item);
    }
    IFileOpenDialog_Release(d);
    open = FALSE;
}

static void CALLBACK delete_captures(HWND hwnd, UINT msg, UINT_PTR timer, DWORD now)
{
    static BOOL open; wchar_t text[128]; int count = inspect_captures(FALSE);
    (void)hwnd; (void)msg; (void)now;
    KillTimer(NULL, timer);
    if (open || !count || inspect_any_running()) return;
    open = TRUE;
    swprintf_s(text, ARRAYSIZE(text), count == 1 ? L"Delete %d saved traffic file? You can't undo this." : L"Delete %d saved traffic files? You can't undo this.", count);
    if (MessageBoxW(g_hwnd, text, L"App Sandbox", MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON2) == IDOK && !inspect_any_running()) {
        count = inspect_captures(TRUE);
        send_folder_result(count ? L"Couldn't delete everything. Some files may be in use." : L"");
        net_ui_refresh();
    }
    open = FALSE;
}

static void view_traffic(UINT64 vm)
{
    InspectStatus inspect;
    inspect_get_status(vm, &inspect);
    if (inspect.url[0]) open_without_admin(inspect.url);
}

static void open_setup_files(UINT64 vm)
{
    InspectStatus inspect;
    inspect_get_status(vm, &inspect);
    if (inspect.setup[0]) open_without_admin(inspect.setup);
}

static BOOL inspecting(UINT64 vm)
{
    InspectStatus s;
    inspect_get_status(vm, &s);
    return s.state == INSPECT_ON;
}

#define SAME_CLICK_MS 250

static void CALLBACK inspect_menu(HWND hwnd, UINT msg, UINT_PTR timer, DWORD now)
{
    static ULONGLONG closed; HMENU menu; int choice;
    (void)hwnd; (void)msg; (void)now;
    KillTimer(NULL, timer);
    if (g_menu_open || GetTickCount64() - closed < SAME_CLICK_MS || !inspecting(g_menu_vm) || !(menu = CreatePopupMenu())) return;
    AppendMenuW(menu, MF_STRING, 1, L"View traffic");
    AppendMenuW(menu, MF_STRING, 2, L"Stop Inspect");
    g_menu_open = TRUE;
    choice = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTALIGN, g_menu_at.x, g_menu_at.y, 0, g_hwnd, NULL);
    g_menu_open = FALSE; closed = GetTickCount64();
    DestroyMenu(menu);
    if (!inspecting(g_menu_vm)) return;
    if (choice == 1) view_traffic(g_menu_vm);
    if (choice == 2) inspect_stop(g_menu_vm);
}

static void run_after_page_message(TIMERPROC action) { SetTimer(NULL, 0, USER_TIMER_MINIMUM, action); }

static BOOL run_action(const wchar_t *action, const wchar_t *json)
{
    if (!wcscmp(action, L"netDecide")) {
        static NetGateRequest waiting[NETGATE_MAX_WAITING]; const wchar_t *title = NULL; int id; BOOL allow = FALSE, always = FALSE;
        if (!json_get_int(json, L"id", &id) || !json_get_bool(json, L"allow", &allow)) return TRUE;
        json_get_bool(json, L"always", &always);
        for (int i = 0, n = always ? netgate_get_requests(waiting, ARRAYSIZE(waiting)) : 0; i < n; i++) if (waiting[i].id == id) title = waiting[i].title;
        netgate_decide(id, allow, title);
    } else if (!wcscmp(action, L"netAnswer")) {
        int id, change;
        if (json_get_int(json, L"id", &id) && json_get_int(json, L"change", &change)) netgate_change_answer(id, change);
    } else if (!wcscmp(action, L"netMode")) {
        int mode;
        if (json_get_int(json, L"mode", &mode)) netgate_set_mode(mode);
    } else if (!wcscmp(action, L"netVmMode")) {
        wchar_t id[ASB_VM_ID_TEXT_SIZE]; int mode; VmInstance *vm;
        if (json_get_string(json, L"vm", id, ARRAYSIZE(id)) && json_get_int(json, L"mode", &mode) && (vm = asb_find_vm_by_id(asb_vm_id_parse_w(id))) != NULL)
            netgate_set_vm_mode(vm->unique_id, vm->name, mode);
    } else if (!wcscmp(action, L"netInspect")) {
        wchar_t id[ASB_VM_ID_TEXT_SIZE]; BOOL on = FALSE;
        if (!json_get_string(json, L"vm", id, ARRAYSIZE(id)) || !json_get_bool(json, L"on", &on)) return TRUE;
        if (on) inspect_start(asb_vm_id_parse_w(id), g_captures); else inspect_stop(asb_vm_id_parse_w(id));
    } else if (!wcscmp(action, L"netInspectMenu")) {
        wchar_t id[ASB_VM_ID_TEXT_SIZE]; POINT p; int w, h; RECT r;
        if (json_get_string(json, L"vm", id, ARRAYSIZE(id)) && json_get_int(json, L"x", (int *)&p.x) && json_get_int(json, L"y", (int *)&p.y) &&
            json_get_int(json, L"width", &w) && json_get_int(json, L"height", &h) && w > 0 && h > 0 && GetClientRect(g_hwnd, &r)) {
            p.x = MulDiv(p.x, r.right, w); p.y = MulDiv(p.y, r.bottom, h);
            ClientToScreen(g_hwnd, &p);
            g_menu_vm = asb_vm_id_parse_w(id); g_menu_at = p;
            if (!g_menu_open) run_after_page_message(inspect_menu);
        }
    } else if (!wcscmp(action, L"netInspectView")) {
        wchar_t id[ASB_VM_ID_TEXT_SIZE];
        if (json_get_string(json, L"vm", id, ARRAYSIZE(id))) view_traffic(asb_vm_id_parse_w(id));
    } else if (!wcscmp(action, L"netInspectSetup")) {
        wchar_t id[ASB_VM_ID_TEXT_SIZE];
        if (json_get_string(json, L"vm", id, ARRAYSIZE(id))) open_setup_files(asb_vm_id_parse_w(id));
    } else if (!wcscmp(action, L"netFolderPick")) run_after_page_message(pick_folder);
    else if (!wcscmp(action, L"netFolderDefault")) { if (!inspect_any_running()) use_folder(NULL); }
    else if (!wcscmp(action, L"netFolderOpen")) {
        wchar_t dir[MAX_PATH];
        netgate_get_folder(dir, MAX_PATH);
        open_without_admin(dir);
    } else if (!wcscmp(action, L"netCapturesDelete")) run_after_page_message(delete_captures);
    else if (!wcscmp(action, L"netCaptures")) {
        BOOL on;
        if (json_get_bool(json, L"on", &on)) {
            DWORD value = g_captures = !!on;
            RegSetKeyValueW(HKEY_CURRENT_USER, SETTINGS_KEY, CAPTURES_VALUE, REG_DWORD, &value, sizeof(value));
            net_ui_refresh();
        }
    } else if (!wcscmp(action, L"netPopups")) {
        BOOL on;
        if (json_get_bool(json, L"on", &on)) {
            DWORD value = g_popups = !!on;
            RegSetKeyValueW(HKEY_CURRENT_USER, SETTINGS_KEY, POPUPS_VALUE, REG_DWORD, &value, sizeof(value));
            net_popup_enable(g_popups);
            net_ui_refresh();
        }
    } else if (!wcscmp(action, L"netRuleAdd") || !wcscmp(action, L"netRuleRemove") || !wcscmp(action, L"netRuleMove") || !wcscmp(action, L"netRuleCombine") || !wcscmp(action, L"netRuleSplit") || !wcscmp(action, L"netRuleDescribe")) {
        wchar_t target[256], description[NETGATE_DESCRIPTION]; int port, last; BOOL udp = FALSE, allow = FALSE, described; UINT64 vm, to;
        if (!read_vm_id(json, L"vm", &vm) || !json_get_string(json, L"target", target, ARRAYSIZE(target)) || !json_get_int(json, L"port", &port)) return TRUE;
        if (!json_get_int(json, L"portTo", &last)) last = port;
        port = netgate_ports(port, last);
        json_get_bool(json, L"udp", &udp);
        json_get_bool(json, L"allow", &allow);
        described = json_get_string(json, L"description", description, ARRAYSIZE(description));
        if (!wcscmp(action, L"netRuleRemove")) netgate_remove_rule(vm, target, port, udp);
        else if (!wcscmp(action, L"netRuleDescribe")) { if (described) netgate_describe_rule(vm, target, port, udp, description); }
        else if (!wcscmp(action, L"netRuleSplit")) netgate_split_rule(vm, target, port, udp);
        else if (!wcscmp(action, L"netRuleCombine")) netgate_combine_rules(vm, target, port, udp, allow);
        else if (!wcscmp(action, L"netRuleMove")) {
            if (read_vm_id(json, L"to", &to)) netgate_move_rule(vm, to, target, port, udp, allow);
        } else {
            const BOOL network = !wcscmp(target, NETGATE_FROM_NETWORK), incoming = netgate_is_incoming(target);
            wchar_t devices[256]; int pc_port;
            if (!json_get_int(json, L"pcPort", &pc_port)) pc_port = netgate_first_port(port);
            if (!json_get_string(json, L"devices", devices, ARRAYSIZE(devices))) devices[0] = 0;
            const int problem = network ? netgate_check_network_rule(vm, port, udp, pc_port, devices) : LAN_RULE_OK;
            const BOOL ok = network ? allow && netgate_add_network_rule(vm, port, udp, pc_port, devices) : netgate_add_rule(vm, target, port, udp, allow), pc = !_wcsicmp(target, NETGATE_THIS_PC); wchar_t reply[96];
            if (ok && described) netgate_describe_rule(vm, target, port, udp, description);
            swprintf_s(reply, ARRAYSIZE(reply), L"{\"type\":\"networkRuleResult\",\"ok\":%s,\"why\":\"%s\"}", ok ? L"true" : L"false", ok ? L"" : incoming && !vm ? L"inVm" : incoming && netgate_vm_port_refused(port) ? L"vmPort" : problem != LAN_RULE_OK ? lan_rule_problem(problem) : pc && netgate_pc_port_refused(port, udp) ? L"pcPort" :
                pc && !vm ? L"pcVm" : netgate_is_pc_address(target) ? L"pc" : !vm && netgate_is_home_address(target) ? L"homeVm" : L"");
            webview2_post(reply);
        }
    } else if (!wcscmp(action, L"netCopySave") || !wcscmp(action, L"netCopyRestore") || !wcscmp(action, L"netCopyDelete")) {
        const BOOL save = !wcscmp(action, L"netCopySave"), restore = !wcscmp(action, L"netCopyRestore"); wchar_t text[256], problem[256] = L"";
        if (!json_get_string(json, save ? L"name" : L"id", text, ARRAYSIZE(text))) return TRUE;
        if (save) netgate_save_copy(text, problem, ARRAYSIZE(problem));
        else if (restore) netgate_restore_copy(text, vm_exists, problem, ARRAYSIZE(problem));
        else netgate_delete_copy(text, problem, ARRAYSIZE(problem));
        send_copy_result(save ? L"save" : restore ? L"restore" : L"delete", problem);
    } else if (!wcscmp(action, L"netClear")) netgate_clear_session();
    else return FALSE;
    return TRUE;
}

BOOL net_ui_action(const wchar_t *action, const wchar_t *json)
{
    int group = 0; BOOL known;
    if (wcsncmp(action, L"net", 3)) return FALSE;
    if (!wcscmp(action, L"netUndo") || !wcscmp(action, L"netRedo")) { netgate_undo(action[3] == L'R'); return TRUE; }
    json_get_int(json, L"group", &group);
    netgate_step_begin();
    known = run_action(action, json);
    netgate_step_end(group);
    return known;
}

void net_ui_tray(HMENU menu, const MENUINFO *style, BOOL (*append)(HMENU, UINT_PTR, const wchar_t *, UINT))
{
    static const wchar_t *modes[] = { L"Ask", L"Allow all", L"Block" };
    HMENU sub = CreatePopupMenu();
    NetGateStatus status;
    if (!sub) return;
    netgate_get_status(&status);
    SetMenuInfo(sub, style);
    for (int i = 0; i < ARRAYSIZE(modes); i++) {
        wchar_t label[64];
        swprintf_s(label, ARRAYSIZE(label), L"%s%s", status.mode == i ? L"\u2713  " : L"     ", modes[i]);
        append(sub, NET_UI_TRAY_BASE + i, label, 0);
    }
    if (!append(menu, (UINT_PTR)sub, L"Firewall", MF_POPUP)) DestroyMenu(sub);
}

BOOL net_ui_tray_command(int cmd)
{
    if (cmd < NET_UI_TRAY_BASE || cmd > NET_UI_TRAY_BASE + NETGATE_BLOCK) return FALSE;
    netgate_step_begin();
    netgate_set_mode(cmd - NET_UI_TRAY_BASE);
    netgate_step_end(0);
    return TRUE;
}
