#include <windows.h>
#include <windowsx.h>
#include <dwmapi.h>
#include <math.h>
#include <stdio.h>
#include "net_popup.h"
#include "net_ui.h"
#include "netgate.h"
#include "resource.h"

#pragma comment(lib, "dwmapi.lib")

#define POPUP_CLASS  L"AppSandboxNetPopup"
#define SETTLE_MS    600
#define WIDTH        440
#define BG           RGB(0x21, 0x22, 0x26)
#define BORDER       RGB(0x40, 0x41, 0x45)
#define DIVIDER      RGB(0x32, 0x33, 0x37)
#define TEXT_MAIN    RGB(0xF2, 0xF3, 0xF6)
#define TEXT_DIM     RGB(0xA3, 0xA7, 0xB0)
#define ACCENT       RGB(0x89, 0xBA, 0xFF)
#define WARNING      RGB(0xED, 0xB9, 0x70)
#define CTRL         RGB(0x29, 0x2B, 0x30)
#define CTRL_BORDER  RGB(0x3A, 0x3D, 0x44)
#define CTRL_HOVER   RGB(0x3A, 0x3A, 0x3A)
#define HOVER_BORDER RGB(0x55, 0x55, 0x55)
#define CHOSEN       RGB(0x38, 0x3A, 0x41)
#define PRIMARY      RGB(0x32, 0x6F, 0xDA)
#define PRIMARY_EDGE RGB(0x46, 0x83, 0xEF)
#define PRIMARY_OVER RGB(0x3D, 0x7B, 0xEA)

enum { FONT_SMALL, FONT_NORMAL, FONT_STRONG, FONT_TITLE, FONT_COUNT };
enum { HIT_NONE, HIT_ALLOW, HIT_BLOCK, HIT_ALL, HIT_SESSION, HIT_ALWAYS, HIT_DETAILS, HIT_PREV, HIT_NEXT, HIT_CLOSE, HIT_COUNT };

static HWND g_popup;
static NetGateRequest g_list[NETGATE_MAX_WAITING];
static int g_waiting, g_at;
static int g_shown_id;
static int g_highest_dismissed_id;
static BOOL g_enabled = TRUE;
static BOOL g_always;
static BOOL g_details = TRUE;
static int g_height_padding;
static int g_hover, g_pressed;
static ULONGLONG g_shown_at;
static RECT g_hits[HIT_COUNT];
static HFONT g_fonts[FONT_COUNT];
static HICON g_icon;
static UINT g_font_dpi;
static DWORD *g_pixels;
static int g_pixels_w, g_pixels_h;

static COLORREF verdict(const NetGateRequest *q, wchar_t *text, size_t cap)
{
    text[0] = 0;
    if (q->has_site && q->confirmed < 0) { wcscpy_s(text, cap, L"Checking site\u2026"); return TEXT_DIM; }
    if (q->has_site && !q->confirmed) { wcscpy_s(text, cap, L"Couldn't confirm this site name"); return WARNING; }
    if (!q->has_site) { wcscpy_s(text, cap, L"No site name"); return WARNING; }
    return TEXT_DIM;
}

BOOL net_popup_verdict(const NetGateRequest *request, wchar_t *text, size_t cap) { return verdict(request, text, cap) == WARNING; }

static void load_fonts(UINT dpi)
{
    static const int size[FONT_COUNT] = { 12, 13, 13, 18 };
    if (dpi == g_font_dpi) return;
    for (int i = 0; i < FONT_COUNT; i++) {
        if (g_fonts[i]) DeleteObject(g_fonts[i]);
        g_fonts[i] = CreateFontW(-MulDiv(size[i], dpi, 96), 0, 0, 0, i >= FONT_STRONG ? FW_SEMIBOLD : FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    }
    if (g_icon) DestroyIcon(g_icon);
    g_icon = LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDI_APPSANDBOX), IMAGE_ICON, MulDiv(16, dpi, 96), MulDiv(16, dpi, 96), 0);
    g_font_dpi = dpi;
}

static int text_block(HDC dc, BOOL paint, int font, COLORREF color, const wchar_t *text, int x, int y, int width, int gap)
{
    RECT r = { x, y, x + width, y + 1 }; UINT flags = DT_WORDBREAK | DT_NOPREFIX | DT_EDITCONTROL;
    SelectObject(dc, g_fonts[font]);
    DrawTextW(dc, text, -1, &r, flags | DT_CALCRECT);
    if (paint) { SetTextColor(dc, color); r.right = x + width; DrawTextW(dc, text, -1, &r, flags); }
    return r.bottom + gap;
}

static void fill(HDC dc, const RECT *r, COLORREF color)
{
    SetDCBrushColor(dc, color);
    FillRect(dc, r, GetStockObject(DC_BRUSH));
}

static int text_width(HDC dc, int font, const wchar_t *text)
{
    SIZE s;
    SelectObject(dc, g_fonts[font]);
    GetTextExtentPoint32W(dc, text, (int)wcslen(text), &s);
    return s.cx;
}

static void blend(int x, int y, COLORREF c, float amount)
{
    DWORD *p; int r, g, b;
    if (x < 0 || y < 0 || x >= g_pixels_w || y >= g_pixels_h || amount <= 0) return;
    if (amount > 1) amount = 1;
    p = &g_pixels[y * g_pixels_w + x]; r = *p >> 16 & 255; g = *p >> 8 & 255; b = *p & 255;
    r += (int)((GetRValue(c) - r) * amount); g += (int)((GetGValue(c) - g) * amount); b += (int)((GetBValue(c) - b) * amount);
    *p = (DWORD)(r << 16 | g << 8 | b);
}

static void rounded(const RECT *r, float radius, float edge, COLORREF inside, COLORREF border)
{
    float cx = (r->left + r->right) / 2.0f, cy = (r->top + r->bottom) / 2.0f, hw = (r->right - r->left) / 2.0f - radius, hh = (r->bottom - r->top) / 2.0f - radius;
    GdiFlush();
    for (int y = r->top; y < r->bottom; y++) for (int x = r->left; x < r->right; x++) {
        float dx = fabsf(x + 0.5f - cx) - hw, dy = fabsf(y + 0.5f - cy) - hh, ox = max(dx, 0), oy = max(dy, 0);
        float d = sqrtf(ox * ox + oy * oy) + min(max(dx, dy), 0) - radius;
        blend(x, y, border, 0.5f - d);
        blend(x, y, inside, 0.5f - d - edge);
    }
}

static void stroke(float x1, float y1, float x2, float y2, float thick, COLORREF c)
{
    float vx = x2 - x1, vy = y2 - y1, len = vx * vx + vy * vy;
    GdiFlush();
    for (int y = (int)(min(y1, y2) - thick); y <= (int)(max(y1, y2) + thick); y++) for (int x = (int)(min(x1, x2) - thick); x <= (int)(max(x1, x2) + thick); x++) {
        float px = x + 0.5f - x1, py = y + 0.5f - y1, t = (px * vx + py * vy) / len;
        t = min(max(t, 0), 1); px -= t * vx; py -= t * vy;
        blend(x, y, c, 0.5f + thick / 2 - sqrtf(px * px + py * py));
    }
}

static void control(HDC dc, BOOL paint, int hit, const wchar_t *label, int left, int top, int width, int height, BOOL primary, UINT dpi)
{
    BOOL over = g_hover == hit; RECT *r = &g_hits[hit]; COLORREF inside = CTRL, edge = CTRL_BORDER;
    SetRect(r, left, top, left + width, top + MulDiv(height, dpi, 96));
    if (!paint) return;
    if (primary) { inside = over ? PRIMARY_OVER : PRIMARY; edge = PRIMARY_EDGE; }
    else if (over) { inside = CTRL_HOVER; edge = HOVER_BORDER; }
    rounded(r, 6 * dpi / 96.0f, dpi / 96.0f, inside, edge);
    SelectObject(dc, g_fonts[FONT_STRONG]); SetTextColor(dc, primary ? RGB(255, 255, 255) : TEXT_MAIN);
    DrawTextW(dc, label, -1, r, DT_SINGLELINE | DT_CENTER | DT_VCENTER | DT_NOPREFIX);
}

static void choice(HDC dc, BOOL paint, const RECT *r, UINT dpi)
{
    static const wchar_t *labels[] = { L"Until App Sandbox closes", L"Always" };
    int line = max(1, MulDiv(1, dpi, 96)), middle = (r->left + r->right) / 2;
    SetRect(&g_hits[HIT_SESSION], r->left, r->top, middle, r->bottom);
    SetRect(&g_hits[HIT_ALWAYS], middle, r->top, r->right, r->bottom);
    if (!paint) return;
    rounded(r, 6 * dpi / 96.0f, (float)line, BG, CTRL_BORDER);
    for (int i = 0; i < 2; i++) {
        BOOL chosen = i == g_always, over = g_hover == HIT_SESSION + i; RECT half = g_hits[HIT_SESSION + i], flat;
        if (chosen) {
            InflateRect(&half, 0, -line);
            if (i) half.right -= line; else half.left += line;
            rounded(&half, 5 * dpi / 96.0f, 0, CHOSEN, CHOSEN);
            flat = half;
            if (i) flat.right = middle + (half.right - middle) / 2; else flat.left = middle - (middle - half.left) / 2;
            fill(dc, &flat, CHOSEN);
        }
        SelectObject(dc, g_fonts[FONT_SMALL]); SetTextColor(dc, chosen || over ? TEXT_MAIN : TEXT_DIM);
        DrawTextW(dc, labels[i], -1, &g_hits[HIT_SESSION + i], DT_SINGLELINE | DT_CENTER | DT_VCENTER | DT_NOPREFIX);
    }
    { RECT divider = { middle, r->top + line, middle + line, r->bottom - line }; fill(dc, &divider, CTRL_BORDER); }
}

static void chevron(int x, int y, int dx, int dy, COLORREF c, UINT dpi)
{
    float u = dpi / 96.0f, t = 1.5f * u, a = 3.5f * u, b = 1.8f * u;
    if (dx) { stroke(x - b * dx, y - a, x + b * dx, (float)y, t, c); stroke(x + b * dx, (float)y, x - b * dx, y + a, t, c); }
    else { stroke(x - a, y - b * dy, (float)x, y + b * dy, t, c); stroke((float)x, y + b * dy, x + a, y - b * dy, t, c); }
}

static int detail(HDC dc, BOOL paint, const wchar_t *label, const wchar_t *value, const wchar_t *note, int x, int y, int w, UINT dpi)
{
    int left = x + MulDiv(88, dpi, 96), below;
    text_block(dc, paint, FONT_SMALL, TEXT_DIM, label, x, y + MulDiv(1, dpi, 96), left - x, 0);
    below = text_block(dc, paint, FONT_NORMAL, TEXT_MAIN, value, left, y, x + w - left, 0);
    if (note && note[0]) {
        int after = left + text_width(dc, FONT_NORMAL, value) + MulDiv(8, dpi, 96);
        if (after + text_width(dc, FONT_SMALL, note) <= x + w) text_block(dc, paint, FONT_SMALL, TEXT_DIM, note, after, y + MulDiv(1, dpi, 96), x + w - after, 0);
        else below = text_block(dc, paint, FONT_SMALL, TEXT_DIM, note, left, below, x + w - left, 0);
    }
    return below + MulDiv(5, dpi, 96);
}

static int layout(HDC dc, BOOL paint, int width, UINT dpi)
{
    #define S(n) MulDiv(n, dpi, 96)
    const NetGateRequest *q = &g_list[g_at]; COLORREF tone;
    wchar_t line[400], text[128], vm[128]; int x = S(20), w = width - S(40), y = S(16), right = x + w, tw; RECT r;
    ZeroMemory(g_hits, sizeof(g_hits));
    SetBkMode(dc, TRANSPARENT);

    if (paint && g_icon) DrawIconEx(dc, x, y, g_icon, S(16), S(16), 0, NULL, DI_NORMAL);
    text_block(dc, paint, FONT_SMALL, TEXT_DIM, L"App Sandbox", x + S(23), y, w, 0);
    SetRect(&g_hits[HIT_CLOSE], right - S(20), y - S(4), right + S(4), y + S(20));
    if (paint) {
        const RECT *h = &g_hits[HIT_CLOSE]; float u = dpi / 96.0f, cx = (h->left + h->right) / 2.0f, cy = (h->top + h->bottom) / 2.0f; COLORREF c = g_hover == HIT_CLOSE ? TEXT_MAIN : TEXT_DIM;
        if (g_hover == HIT_CLOSE) rounded(h, 6 * u, 0, CTRL_HOVER, CTRL_HOVER);
        stroke(cx - 4 * u, cy - 4 * u, cx + 4 * u, cy + 4 * u, 1.3f * u, c);
        stroke(cx - 4 * u, cy + 4 * u, cx + 4 * u, cy - 4 * u, 1.3f * u, c);
    }
    if (g_waiting > 1) {
        int end = right - S(32);
        swprintf_s(line, ARRAYSIZE(line), L"%d of %d", g_at + 1, g_waiting);
        tw = text_width(dc, FONT_SMALL, line);
        SetRect(&g_hits[HIT_NEXT], end - S(20), y - S(4), end + S(4), y + S(20));
        SetRect(&g_hits[HIT_PREV], end - S(44) - tw, y - S(4), end - S(20) - tw, y + S(20));
        text_block(dc, paint, FONT_SMALL, TEXT_DIM, line, end - S(22) - tw, y, w, 0);
        for (int hit = HIT_PREV; paint && hit <= HIT_NEXT; hit++) {
            const RECT *h = &g_hits[hit];
            if (g_hover == hit) rounded(h, 6 * dpi / 96.0f, 0, CTRL_HOVER, CTRL_HOVER);
            chevron((h->left + h->right) / 2, (h->top + h->bottom) / 2, hit == HIT_NEXT ? 1 : -1, 0, g_hover == hit ? TEXT_MAIN : TEXT_DIM, dpi);
        }
    }
    y += S(30);

    tone = verdict(q, text, ARRAYSIZE(text));
    net_ui_vm_name(q->vm_address, vm, ARRAYSIZE(vm));
    swprintf_s(line, ARRAYSIZE(line), L"%s wants to connect to", vm);
    y = text_block(dc, paint, FONT_NORMAL, TEXT_DIM, line, x, y, w, S(2));
    y = text_block(dc, paint, FONT_TITLE, TEXT_MAIN, q->title, x, y, w, text[0] ? S(2) : S(12));

    if (text[0]) y = text_block(dc, paint, FONT_NORMAL, tone, text, x, y, w, S(12));

    y = detail(dc, paint, L"Program", q->app[0] ? q->app : L"Unknown", q->app_about, x, y, w, dpi);
    if (g_details) {
        if (q->app_path[0]) y = detail(dc, paint, L"Location", q->app_path, NULL, x, y, w, dpi);
        if (q->app_parent[0]) y = detail(dc, paint, L"Started by", q->app_parent, NULL, x, y, w, dpi);
        if (q->has_site) y = detail(dc, paint, L"Address", q->address, NULL, x, y, w, dpi);
        if (netgate_last_port(q->port) > netgate_first_port(q->port)) swprintf_s(line, ARRAYSIZE(line), L"%d-%d (%s)", netgate_first_port(q->port), netgate_last_port(q->port), q->udp ? L"UDP" : L"TCP");
        else swprintf_s(line, ARRAYSIZE(line), L"%d (%s)", q->port, q->udp ? L"UDP" : L"TCP");
        y = detail(dc, paint, L"Port", line, NULL, x, y, w, dpi);
        y = detail(dc, paint, L"Asked at", q->first_seen, NULL, x, y, w, dpi);
    }
    tw = text_width(dc, FONT_SMALL, g_details ? L"Hide details" : L"Show details");
    SetRect(&g_hits[HIT_DETAILS], x, y - S(2), x + tw + S(20), y + S(20));
    text_block(dc, paint, FONT_SMALL, g_hover == HIT_DETAILS ? TEXT_MAIN : ACCENT, g_details ? L"Hide details" : L"Show details", x, y, w, 0);
    if (paint) chevron(x + tw + S(11), y + S(9), 0, g_details ? -1 : 1, g_hover == HIT_DETAILS ? TEXT_MAIN : ACCENT, dpi);
    y += S(28) + g_height_padding;
    if (paint) { SetRect(&r, x, y, right, y + max(1, S(1))); fill(dc, &r, DIVIDER); }
    y += S(14);

    y = text_block(dc, paint, FONT_SMALL, TEXT_DIM, L"Remember my answer", x, y, w, S(6));
    SetRect(&r, x, y, right, y + S(30));
    choice(dc, paint, &r, dpi);
    y += S(30);
    y += S(16);

    control(dc, paint, HIT_ALLOW, L"Allow", right - S(96), y, S(96), 32, TRUE, dpi);
    control(dc, paint, HIT_BLOCK, L"Block", right - S(200), y, S(96), 32, FALSE, dpi);
    if (g_waiting > 1) {
        swprintf_s(line, ARRAYSIZE(line), L"Block %d waiting", g_waiting);
        control(dc, paint, HIT_ALL, line, x, y, text_width(dc, FONT_STRONG, line) + S(26), 32, FALSE, dpi);
    }
    return y + S(32) + S(18);
    #undef S
}

static void wait_for_next_frame(void) { DwmFlush(); }

static void render(HDC dc, int width, int height, UINT dpi, const RECT *to)
{
    BITMAPINFO info = { { sizeof(BITMAPINFOHEADER), width, -height, 1, 32, BI_RGB } }; RECT r = { 0, 0, width, height }, now;
    HDC mem = CreateCompatibleDC(dc); HBITMAP bmp = CreateDIBSection(mem, &info, DIB_RGB_COLORS, (void **)&g_pixels, NULL, 0); HGDIOBJ old, font;
    if (!bmp) { DeleteDC(mem); return; }
    g_pixels_w = width; g_pixels_h = height;
    old = SelectObject(mem, bmp); font = GetCurrentObject(mem, OBJ_FONT);
    fill(mem, &r, BG);
    layout(mem, TRUE, width, dpi);
    GdiFlush();
    if (to) {
        BOOL shown = IsWindowVisible(g_popup);
        GetWindowRect(g_popup, &now);
        if (!shown || !EqualRect(&now, to)) {
            if (shown) wait_for_next_frame();
            SetWindowPos(g_popup, HWND_TOPMOST, to->left, to->top, width, height, SWP_NOACTIVATE | SWP_SHOWWINDOW | SWP_NOCOPYBITS | SWP_NOREDRAW);
        }
        dc = GetDC(g_popup);
    }
    BitBlt(dc, 0, 0, width, height, mem, 0, 0, SRCCOPY);
    if (to) { ReleaseDC(g_popup, dc); ValidateRect(g_popup, NULL); }
    SelectObject(mem, font); SelectObject(mem, old); DeleteObject(bmp); DeleteDC(mem);
    g_pixels = NULL;
}

static int hit_test(LPARAM lp)
{
    POINT p = { GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
    for (int i = 1; i < HIT_COUNT; i++) if (PtInRect(&g_hits[i], p)) return i;
    return HIT_NONE;
}

static void place(void)
{
    UINT dpi = GetDpiForWindow(g_popup); int width = MulDiv(WIDTH, dpi, 96), margin = MulDiv(12, dpi, 96), height = 0, own = 0, at = g_at; HDC dc; MONITORINFO mi = { sizeof(mi) }; RECT to;
    if (!g_waiting) return;
    dc = GetDC(g_popup);
    load_fonts(dpi);
    g_height_padding = 0;
    for (g_at = 0; g_at < g_waiting; g_at++) {
        int h = layout(dc, FALSE, width, dpi);
        if (g_at == at) own = h;
        height = max(height, h);
    }
    g_at = at; g_height_padding = height - own;
    ReleaseDC(g_popup, dc);
    GetMonitorInfoW(MonitorFromWindow(g_popup, MONITOR_DEFAULTTOPRIMARY), &mi);
    to.right = mi.rcWork.right - margin; to.bottom = mi.rcWork.bottom - margin; to.left = to.right - width; to.top = to.bottom - height;
    render(NULL, width, height, dpi, &to);
}

static void show_request(int at, BOOL settle)
{
    g_at = at; g_shown_id = g_list[at].id;
    g_always = FALSE;
    if (settle) { g_shown_at = GetTickCount64(); g_pressed = HIT_NONE; }
}

static void answer(BOOL allow)
{
    const NetGateRequest *q = &g_list[g_at];
    netgate_step_begin();
    netgate_decide(q->id, allow, g_always ? q->title : NULL);
    netgate_step_end(0);
}

static LRESULT CALLBACK popup_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_MOUSEACTIVATE: return MA_NOACTIVATE;
    case WM_ERASEBKGND:    return 1;
    case WM_DPICHANGED:    place(); return 0;
    case WM_SETCURSOR:     SetCursor(LoadCursorW(NULL, g_hover ? IDC_HAND : IDC_ARROW)); return TRUE;
    case WM_MOUSEMOVE: {
        TRACKMOUSEEVENT t = { sizeof(t), TME_LEAVE, hwnd, 0 }; int hit = hit_test(lp);
        if (hit != g_hover) { g_hover = hit; InvalidateRect(hwnd, NULL, FALSE); }
        TrackMouseEvent(&t);
        return 0;
    }
    case WM_MOUSELEAVE: g_hover = g_pressed = HIT_NONE; InvalidateRect(hwnd, NULL, FALSE); return 0;
    case WM_LBUTTONDOWN: g_pressed = GetTickCount64() - g_shown_at > SETTLE_MS ? hit_test(lp) : HIT_NONE; return 0;
    case WM_LBUTTONUP: {
        int hit = hit_test(lp), pressed = g_pressed;
        g_pressed = HIT_NONE;
        if (!hit || hit != pressed || !g_waiting) return 0;
        switch (hit) {
        case HIT_ALLOW: case HIT_BLOCK: answer(hit == HIT_ALLOW); return 0;
        case HIT_ALL:
            netgate_step_begin();
            for (int i = 0; i < g_waiting; i++) netgate_decide(g_list[i].id, FALSE, NULL);
            netgate_step_end(0);
            return 0;
        case HIT_CLOSE:   for (int i = 0; i < g_waiting; i++) g_highest_dismissed_id = max(g_highest_dismissed_id, g_list[i].id); net_popup_refresh(NULL); return 0;
        case HIT_SESSION: g_always = FALSE; break;
        case HIT_ALWAYS:  g_always = TRUE; break;
        case HIT_DETAILS: g_details = !g_details; break;
        case HIT_PREV:    show_request((g_at + g_waiting - 1) % g_waiting, FALSE); break;
        case HIT_NEXT:    show_request((g_at + 1) % g_waiting, FALSE); break;
        }
        place();
        return 0;
    }
    case WM_PRINTCLIENT:
    case WM_PAINT: {
        PAINTSTRUCT ps; RECT r; HDC dc = msg == WM_PAINT ? BeginPaint(hwnd, &ps) : (HDC)wp;
        GetClientRect(hwnd, &r);
        render(dc, r.right, r.bottom, GetDpiForWindow(hwnd), NULL);
        if (msg == WM_PAINT) EndPaint(hwnd, &ps);
        return 0;
    }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

void net_popup_refresh(HINSTANCE instance)
{
    int at = -1, n = g_enabled ? netgate_get_requests(g_list, ARRAYSIZE(g_list)) : 0;
    g_waiting = 0;
    for (int i = 0; i < n; i++) if (g_list[i].id > g_highest_dismissed_id) g_list[g_waiting++] = g_list[i];
    if (!g_waiting) { g_shown_id = 0; if (g_popup) ShowWindow(g_popup, SW_HIDE); return; }
    for (int i = 0; i < g_waiting; i++) if (g_list[i].id == g_shown_id) at = i;
    if (at < 0) show_request(min(g_at, g_waiting - 1), TRUE);
    else g_at = at;
    if (!g_popup) {
        WNDCLASSEXW wc = { sizeof(wc) }; POINT p; HMONITOR mon; MONITORINFO mi = { sizeof(mi) }; HWND front = GetForegroundWindow();
        wc.lpfnWndProc = popup_proc; wc.hInstance = instance; wc.lpszClassName = POPUP_CLASS; wc.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(IDI_APPSANDBOX));
        RegisterClassExW(&wc);
        GetCursorPos(&p);
        mon = front ? MonitorFromWindow(front, MONITOR_DEFAULTTOPRIMARY) : MonitorFromPoint(p, MONITOR_DEFAULTTOPRIMARY);
        GetMonitorInfoW(mon, &mi);
        g_popup = CreateWindowExW(WS_EX_TOPMOST | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW, POPUP_CLASS, L"App Sandbox request", WS_POPUP,
                                  mi.rcWork.right - 460, mi.rcWork.bottom - 260, WIDTH, 240, NULL, NULL, instance, NULL);
        if (!g_popup) return;
        {
            DWORD corners = DWMWCP_ROUND; COLORREF border = BORDER;
            DwmSetWindowAttribute(g_popup, DWMWA_WINDOW_CORNER_PREFERENCE, &corners, sizeof(corners));
            DwmSetWindowAttribute(g_popup, DWMWA_BORDER_COLOR, &border, sizeof(border));
        }
    } else if (!IsWindowVisible(g_popup)) {
        HWND front = GetForegroundWindow(); MONITORINFO mi = { sizeof(mi) };
        if (front && GetMonitorInfoW(MonitorFromWindow(front, MONITOR_DEFAULTTOPRIMARY), &mi))
            SetWindowPos(g_popup, NULL, mi.rcWork.right - 460, mi.rcWork.bottom - 260, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    }
    place();
}

void net_popup_enable(BOOL on) { g_enabled = on; }

void net_popup_destroy(void)
{
    if (g_popup) DestroyWindow(g_popup);
    g_popup = NULL;
    g_shown_id = g_waiting = g_at = 0;
    if (g_icon) { DestroyIcon(g_icon); g_icon = NULL; }
    for (int i = 0; i < FONT_COUNT; i++) { if (g_fonts[i]) DeleteObject(g_fonts[i]); g_fonts[i] = NULL; }
    g_font_dpi = 0;
}
