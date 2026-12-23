#include "agent_gui.hpp"

#include "agent_host_info.hpp"
#include "ValkAgent_res.h"
#include "debug_session.hpp"
#include "profiler_session.hpp"
#include "tcp_server.hpp"
#include "win32_process_backend.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <commctrl.h>

#include <atomic>
#include <condition_variable>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace wdbg {
namespace {

constexpr UINT WM_APP_REFRESH = WM_APP + 1;
constexpr UINT_PTR kRefreshTimer = 1;
constexpr wchar_t kWindowClass[] = L"ValkyrieDbgAgentWnd";
constexpr int kProcColumns = 5;
constexpr const wchar_t* kProcColumnNames[kProcColumns] = {L"PID", L"Image", L"Target", L"State", L"Target DLLs"};
constexpr int kProcColumnWidths[kProcColumns] = {64, 190, 56, 210, 320};

enum : int {
    IDM_EXIT = 40001,
    IDM_OPTIONS,
    IDM_COPYINFO,
    IDM_COPYLOG,
    IDM_CLEARLOG,
    IDM_ABOUT,
    IDC_STATUS = 2001,
    IDC_HOSTINFO,
    IDC_ADDRS,
    IDC_RETRY,
    IDC_PROCLABEL,
    IDC_PROCS,
    IDC_DETACH,
    IDC_KILL,
    IDC_LOGLABEL,
    IDC_LOG,  // 2010: tools/tests_extended.py case 176 reads it cross-process
    IDC_KILLONE,
    IDM_CTX_KILLONE,
};

std::wstring Widen(const std::string& s) {
    if (s.empty()) return {};
    UINT cp = CP_UTF8;
    int n = MultiByteToWideChar(cp, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) {
        cp = CP_ACP;
        n = MultiByteToWideChar(cp, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    }
    std::wstring w(static_cast<size_t>(n > 0 ? n : 0), L'\0');
    if (n > 0) MultiByteToWideChar(cp, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::wstring IniPath() {
    wchar_t path[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring p(path, n);
    const size_t slash = p.find_last_of(L"\\/");
    return (slash == std::wstring::npos ? std::wstring() : p.substr(0, slash + 1)) + L"ValkAgent.ini";
}

uint16_t ReadIniPort() {
    const UINT v = GetPrivateProfileIntW(L"agent", L"port", 0, IniPath().c_str());
    return (v >= 1 && v <= 65535) ? static_cast<uint16_t>(v) : 0;
}

void WriteIniPort(uint16_t port) {
    WritePrivateProfileStringW(L"agent", L"port", std::to_wstring(port).c_str(), IniPath().c_str());
}

// IPv4 addresses of the interfaces that are up, loopback excluded (what another machine would connect to).
std::vector<std::string> LocalIPv4Addresses() {
    std::vector<std::string> out;
    ULONG size = 16 * 1024;
    std::vector<uint8_t> buf;
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 3 && rc == ERROR_BUFFER_OVERFLOW; ++attempt) {
        buf.resize(size);
        rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                  nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &size);
    }
    if (rc != NO_ERROR) return out;
    for (auto* a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()); a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) continue;
            char ip[64]{};
            auto* sin = reinterpret_cast<sockaddr_in*>(u->Address.lpSockaddr);
            if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip))) out.emplace_back(ip);
        }
    }
    return out;
}

bool CopyToClipboard(HWND owner, const std::wstring& text) {
    if (!OpenClipboard(owner)) return false;
    EmptyClipboard();
    const size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    bool ok = false;
    if (mem) {
        if (void* p = GlobalLock(mem)) {
            std::memcpy(p, text.c_str(), bytes);
            GlobalUnlock(mem);
            ok = SetClipboardData(CF_UNICODETEXT, mem) != nullptr;
        }
        if (!ok) GlobalFree(mem);
    }
    CloseClipboard();
    return ok;
}

class AgentWindow {
public:
    using Traits = WinX64AgentTraits;
    using Session = DebugSessionT<Traits>;
    using Profiler = ProfilerSessionT<Traits>;
    using Server = TcpServerT<Traits>;

    explicit AgentWindow(uint16_t port)
        : m_session([this](MsgType type, const std::vector<uint8_t>& payload) { OnSessionEvent(type, payload); }),
          m_profiler([this](MsgType type, const std::vector<uint8_t>& payload) { OnProfilerEvent(type, payload); }),
          m_port(port) {
        m_host = QueryAgentHostInfo();
        m_hostLine = AgentHostDisplayLine(m_host);
    }

    int Run(HINSTANCE inst, uint16_t iniPort, bool portFromArgs);

private:
    // ---- session / server plumbing (worker threads) ----
    void OnSessionEvent(MsgType type, const std::vector<uint8_t>& payload) {
        {
            std::lock_guard<std::mutex> lk(m_serverMtx);
            if (m_server) m_server->SendEvent(type, payload);
        }
        m_model.OnEvent(type, payload); // debug thread: decode + brief lock + PostMessage, never blocks
    }

    void OnProfilerEvent(MsgType type, const std::vector<uint8_t>& payload) {
        std::lock_guard<std::mutex> lk(m_serverMtx);
        if (m_server) m_server->SendEvent(type, payload);
    }

    void Poke() {
        if (m_hwnd && !m_refreshPosted.exchange(true)) PostMessageW(m_hwnd, WM_APP_REFRESH, 0, 0);
    }

    void ServerLoop() {
        while (!m_quit) {
            {
                auto server = std::make_unique<Server>(m_port.load(), m_session, &m_profiler);
                server->SetObserver([this](const ServerNote& n) { m_model.OnServerNote(n); });
                {
                    std::lock_guard<std::mutex> lk(m_serverMtx);
                    m_server = server.get();
                }
                if (!m_quit) server->Run();
                std::lock_guard<std::mutex> lk(m_serverMtx);
                m_server = nullptr;
            }
            // Run() returned: a restart was requested (port change / Retry), we're quitting, or listening failed.
            std::unique_lock<std::mutex> lk(m_wakeMtx);
            m_wakeCv.wait(lk, [&] { return m_restart || m_quit.load(); });
            m_restart = false;
        }
    }

    void RequestRestart(uint16_t port) {
        m_port = port;
        {
            std::lock_guard<std::mutex> lk(m_wakeMtx);
            m_restart = true;
        }
        m_wakeCv.notify_all();
        std::lock_guard<std::mutex> lk(m_serverMtx);
        if (m_server) m_server->Stop();
    }

    void StopServerThread() {
        m_quit = true;
        m_wakeCv.notify_all();
        {
            std::lock_guard<std::mutex> lk(m_serverMtx);
            if (m_server) m_server->Stop();
        }
        if (m_serverThread.joinable()) m_serverThread.join();
    }

    // Detach()/Terminate() block on the debug thread, so they never run on the UI thread.
    void StartSessionAction(bool kill) {
        if (m_actionBusy) return;
        if (m_actionThread.joinable()) m_actionThread.join();
        m_actionBusy = true;
        m_model.Log(kill ? "Kill all (from the agent window)" : "Detach all (from the agent window)");
        m_actionThread = std::thread([this, kill] {
            const bool ok = kill ? m_session.Terminate() : m_session.Detach();
            if (ok) m_model.ClearProcesses(kill ? "Debugged processes killed" : "Detached; the processes keep running");
            m_actionBusy = false;
            Poke();
        });
    }

    void StartKillOne(uint32_t pid, const std::string& image) {
        if (m_actionBusy) return;
        if (m_actionThread.joinable()) m_actionThread.join();
        m_actionBusy = true;
        m_model.Log("Kill process " + std::to_string(pid) + " (" + image + ") (from the agent window)");
        m_actionThread = std::thread([this, pid] {
            if (!m_session.TerminateOne(pid)) m_model.Log("Could not kill process " + std::to_string(pid));
            m_actionBusy = false;
            Poke();
        });
    }

    // Selected row of the process list (pid 0 = none).
    uint32_t SelectedPid(std::string* outImage = nullptr) const {
        const int sel = static_cast<int>(SendMessageW(m_procs, LVM_GETNEXTITEM, static_cast<WPARAM>(-1), LVNI_SELECTED));
        if (sel < 0 || sel >= static_cast<int>(m_rowPids.size())) return 0;
        if (outImage) *outImage = m_rowImages[static_cast<size_t>(sel)];
        return m_rowPids[static_cast<size_t>(sel)];
    }

    void ConfirmKillSelected() {
        std::string image;
        const uint32_t pid = SelectedPid(&image);
        if (pid == 0) return;
        const std::wstring q = L"Kill process " + std::to_wstring(pid) + L" (" + Widen(image) + L")?" +
                               L"\n\nThe other debugged processes keep running.";
        if (MessageBoxW(m_hwnd, q.c_str(), L"ValkyrieDbg Agent", MB_OKCANCEL | MB_ICONWARNING) == IDOK) {
            StartKillOne(pid, image);
            Refresh();
        }
    }

    // ---- window ----
    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);
    static INT_PTR CALLBACK OptionsProc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp);
    LRESULT HandleMessage(UINT msg, WPARAM wp, LPARAM lp);
    void CreateControls();
    void Layout();
    void Refresh();
    void RefreshLog();
    void SetTextIfChanged(HWND h, std::wstring& cache, const std::wstring& text);
    bool ConfirmExit();
    void ShowOptions();
    void CopyConnectionInfo();
    void CopyLog();
    void ShowAbout();
    int Scale(int px) const { return MulDiv(px, m_dpi, 96); }

    AgentStatusModel m_model; // before m_session: the sink feeds it
    Session m_session;
    Profiler m_profiler;
    AgentHostInfo m_host;
    std::string m_hostLine;

    std::atomic<uint16_t> m_port;
    std::atomic<bool> m_quit{false};
    std::atomic<bool> m_refreshPosted{false};
    std::atomic<bool> m_actionBusy{false};
    std::mutex m_serverMtx;
    Server* m_server = nullptr;
    std::mutex m_wakeMtx;
    std::condition_variable m_wakeCv;
    bool m_restart = false;
    std::thread m_serverThread;
    std::thread m_actionThread;

    HINSTANCE m_inst = nullptr;
    std::atomic<HWND> m_hwnd{nullptr}; // read by worker threads in Poke()
    HWND m_status = nullptr, m_hostInfo = nullptr, m_addrs = nullptr, m_retry = nullptr;
    HWND m_procLabel = nullptr, m_procs = nullptr, m_detach = nullptr, m_kill = nullptr, m_killOne = nullptr;
    std::vector<uint32_t> m_rowPids;      // pid per list row (last rebuild)
    std::vector<std::string> m_rowImages;
    HWND m_logLabel = nullptr, m_log = nullptr;
    HWND m_colLabels[5]{};  // Wine only: column names drawn as labels (see CreateControls)
    HFONT m_font = nullptr, m_boldFont = nullptr;
    int m_dpi = 96;
    int m_lineH = 16;

    std::wstring m_statusText, m_titleText, m_addrText, m_procSig;
    std::vector<std::string> m_addresses;
    uint64_t m_logSeq = 0;
    int m_logMaxWidth = 0;
};

LRESULT CALLBACK AgentWindow::WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    AgentWindow* self = nullptr;
    if (msg == WM_NCCREATE) {
        self = static_cast<AgentWindow*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        self->m_hwnd = hwnd;
    } else {
        self = reinterpret_cast<AgentWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }
    return self ? self->HandleMessage(msg, wp, lp) : DefWindowProcW(hwnd, msg, wp, lp);
}

void AgentWindow::CreateControls() {
    HDC dc = GetDC(m_hwnd);
    m_dpi = GetDeviceCaps(dc, LOGPIXELSY);
    if (m_dpi <= 0) m_dpi = 96;

    NONCLIENTMETRICSW ncm{};
    ncm.cbSize = sizeof(ncm);
    if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0)) {
        m_font = CreateFontIndirectW(&ncm.lfMessageFont);
        LOGFONTW bold = ncm.lfMessageFont;
        bold.lfWeight = FW_BOLD;
        m_boldFont = CreateFontIndirectW(&bold);
    }
    if (!m_font) m_font = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
    if (!m_boldFont) m_boldFont = m_font;
    HGDIOBJ old = SelectObject(dc, m_font);
    TEXTMETRICW tm{};
    GetTextMetricsW(dc, &tm);
    m_lineH = tm.tmHeight + Scale(4);
    SelectObject(dc, old);
    ReleaseDC(m_hwnd, dc);

    auto make = [&](const wchar_t* cls, const wchar_t* text, DWORD style, int id, DWORD exStyle = 0) {
        HWND h = CreateWindowExW(exStyle, cls, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 10, 10, m_hwnd,
                                 reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), m_inst, nullptr);
        SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(m_font), FALSE);
        return h;
    };
    m_status = make(L"STATIC", L"Starting...", SS_LEFT | SS_NOPREFIX | SS_ENDELLIPSIS, IDC_STATUS);
    SendMessageW(m_status, WM_SETFONT, reinterpret_cast<WPARAM>(m_boldFont), FALSE);
    m_hostInfo = make(L"STATIC", Widen("Agent: " + m_hostLine + ", pid " + std::to_string(m_host.pid)).c_str(),
                      SS_LEFT | SS_NOPREFIX | SS_ENDELLIPSIS, IDC_HOSTINFO);
    m_addrs = make(L"STATIC", L"", SS_LEFT | SS_NOPREFIX | SS_ENDELLIPSIS, IDC_ADDRS);
    m_retry = make(L"BUTTON", L"Retry", BS_PUSHBUTTON | WS_TABSTOP, IDC_RETRY);
    ShowWindow(m_retry, SW_HIDE);
    m_procLabel = make(L"STATIC", L"Debugged processes", SS_LEFT, IDC_PROCLABEL);
    // Wine with a dark colour scheme (Winlator) paints the ListView header white with the scheme's light text,
    // so the column names vanish (also with classic drawing). There the header is hidden and the names are
    // plain labels above the columns, drawn like every other label.
    const bool ownHeader = m_host.wine;
    m_procs = make(WC_LISTVIEWW, L"",
                   LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER | WS_TABSTOP |
                       (ownHeader ? LVS_NOCOLUMNHEADER : 0),
                   IDC_PROCS, WS_EX_CLIENTEDGE);
    ListView_SetExtendedListViewStyle(m_procs, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    for (int i = 0; i < kProcColumns; ++i) {
        LVCOLUMNW c{};
        c.mask = LVCF_TEXT | LVCF_WIDTH;
        c.pszText = const_cast<wchar_t*>(kProcColumnNames[i]);
        c.cx = Scale(kProcColumnWidths[i]);
        SendMessageW(m_procs, LVM_INSERTCOLUMNW, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(&c));
        if (ownHeader) m_colLabels[i] = make(L"STATIC", kProcColumnNames[i], SS_LEFT | SS_NOPREFIX, 0);
    }
    m_killOne = make(L"BUTTON", L"Kill process", BS_PUSHBUTTON | WS_TABSTOP, IDC_KILLONE);
    m_detach = make(L"BUTTON", L"Detach all", BS_PUSHBUTTON | WS_TABSTOP, IDC_DETACH);
    m_kill = make(L"BUTTON", L"Kill all", BS_PUSHBUTTON | WS_TABSTOP, IDC_KILL);
    m_logLabel = make(L"STATIC", L"Log", SS_LEFT, IDC_LOGLABEL);
    m_log = make(L"LISTBOX", L"", LBS_NOINTEGRALHEIGHT | LBS_NOTIFY | WS_VSCROLL | WS_HSCROLL | WS_TABSTOP, IDC_LOG,
                 WS_EX_CLIENTEDGE);

    HMENU bar = CreateMenu();
    HMENU file = CreatePopupMenu();
    AppendMenuW(file, MF_STRING, IDM_EXIT, L"E&xit");
    HMENU tools = CreatePopupMenu();
    AppendMenuW(tools, MF_STRING, IDM_OPTIONS, L"&Options...");
    AppendMenuW(tools, MF_STRING, IDM_COPYINFO, L"&Copy connection info");
    AppendMenuW(tools, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(tools, MF_STRING, IDM_COPYLOG, L"Copy &log");
    AppendMenuW(tools, MF_STRING, IDM_CLEARLOG, L"C&lear log");
    HMENU help = CreatePopupMenu();
    AppendMenuW(help, MF_STRING, IDM_ABOUT, L"&About");
    AppendMenuW(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(file), L"&File");
    AppendMenuW(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(tools), L"&Tools");
    AppendMenuW(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(help), L"&Help");
    SetMenu(m_hwnd, bar);

    m_addresses = LocalIPv4Addresses();
}

void AgentWindow::Layout() {
    RECT rc{};
    GetClientRect(m_hwnd, &rc);
    const int w = rc.right - rc.left, h = rc.bottom - rc.top;
    const int m = Scale(10), gap = Scale(4);
    const int btnW = Scale(96), btnH = m_lineH + Scale(8);
    const int inner = w - 2 * m;
    int y = m;
    const bool retry = IsWindowVisible(m_retry) != FALSE;
    MoveWindow(m_status, m, y + (retry ? Scale(4) : 0), inner - (retry ? btnW + gap : 0), m_lineH, TRUE);
    if (retry) MoveWindow(m_retry, w - m - btnW, y, btnW, btnH, TRUE);
    y += (retry ? btnH : m_lineH) + gap;
    MoveWindow(m_hostInfo, m, y, inner, m_lineH, TRUE);
    y += m_lineH + gap;
    MoveWindow(m_addrs, m, y, inner, m_lineH, TRUE);
    y += m_lineH + Scale(10);

    const int fixedBelow = m_lineH + btnH + gap * 2 + m_lineH + gap + m;
    const int rest = std::max(Scale(120), h - y - fixedBelow);
    const int listH = std::max(Scale(60), rest * 2 / 5);
    const int logH = std::max(Scale(60), rest - listH);

    MoveWindow(m_procLabel, m, y, inner, m_lineH, TRUE);
    y += m_lineH;
    if (m_colLabels[0]) {
        int x = m + GetSystemMetrics(SM_CXEDGE) + Scale(6);
        for (int i = 0; i < kProcColumns; ++i) {
            const int cw = Scale(kProcColumnWidths[i]);
            MoveWindow(m_colLabels[i], x, y, std::max(1, std::min(cw, m + inner - x)), m_lineH, TRUE);
            x += cw;
        }
        y += m_lineH;
    }
    MoveWindow(m_procs, m, y, inner, listH, TRUE);
    y += listH + gap;
    MoveWindow(m_killOne, m, y, btnW, btnH, TRUE);
    MoveWindow(m_detach, m + (btnW + gap) * 2, y, btnW, btnH, TRUE);
    MoveWindow(m_kill, m + (btnW + gap) * 3, y, btnW, btnH, TRUE);
    y += btnH + gap * 2;
    MoveWindow(m_logLabel, m, y, inner, m_lineH, TRUE);
    y += m_lineH;
    MoveWindow(m_log, m, y, inner, logH, TRUE);
}

void AgentWindow::SetTextIfChanged(HWND h, std::wstring& cache, const std::wstring& text) {
    if (cache != text) {
        cache = text;
        SetWindowTextW(h, text.c_str());
    }
}

void AgentWindow::Refresh() {
    const AgentStatusSnapshot s = m_model.Snapshot();
    const uint16_t port = s.port ? s.port : m_port.load();

    std::wstring status;
    const bool bindFailed = s.bindError != 0 && !s.listening;
    if (bindFailed) {
        status = L"Cannot listen on port " + std::to_wstring(port) + L" (error " + std::to_wstring(s.bindError) +
                 (s.bindError == WSAEADDRINUSE ? L": already in use" : L"") + L"). Use Tools > Options or Retry.";
    } else if (s.clientConnected) {
        status = L"Connected: debugger at " + Widen(s.clientPeer) + L" since " + Widen(s.connectedSince) +
                 L" (port " + std::to_wstring(port) + L")";
    } else if (s.listening) {
        status = L"Listening on port " + std::to_wstring(port) + L", waiting for a debugger";
    } else {
        status = L"Starting on port " + std::to_wstring(port) + L"...";
    }
    SetTextIfChanged(m_status, m_statusText, status);
    if ((IsWindowVisible(m_retry) != FALSE) != bindFailed) {
        ShowWindow(m_retry, bindFailed ? SW_SHOW : SW_HIDE);
        Layout();
    }
    SetTextIfChanged(m_hwnd, m_titleText,
                     L"ValkyrieDbg Agent " + Widen(kValkyrieVersion) + L" - port " + std::to_wstring(port));

    std::string addr = "This machine: ";
    if (m_addresses.empty()) {
        addr += "127.0.0.1";
    } else {
        for (size_t i = 0; i < m_addresses.size(); ++i) addr += (i ? ", " : "") + m_addresses[i];
    }
    addr += "  (port " + std::to_string(port) + "; over adb: adb forward tcp:" + std::to_string(port) + " tcp:" +
            std::to_string(port) + ")";
    SetTextIfChanged(m_addrs, m_addrText, Widen(addr));

    // Process list: rebuild only when what it shows changed.
    std::wstring sig;
    for (const auto& p : s.processes) {
        sig += std::to_wstring(p.pid) + L"|" + Widen(p.image) + L"|" + Widen(p.state) + L"|" + Widen(p.TargetDllList()) + L"\n";
    }
    if (sig != m_procSig) {
        m_procSig = sig;
        const uint32_t keepSel = SelectedPid();
        SendMessageW(m_procs, WM_SETREDRAW, FALSE, 0);
        SendMessageW(m_procs, LVM_DELETEALLITEMS, 0, 0);
        m_rowPids.clear();
        m_rowImages.clear();
        int row = 0;
        for (const auto& p : s.processes) {
            m_rowPids.push_back(p.pid);
            m_rowImages.push_back(p.image);
            const std::wstring cells[] = {std::to_wstring(p.pid), Widen(p.image), p.exeIsTarget ? L"yes" : L"",
                                          Widen(p.state), Widen(p.TargetDllList())};
            LVITEMW it{};
            it.mask = LVIF_TEXT;
            it.iItem = row;
            it.pszText = const_cast<wchar_t*>(cells[0].c_str());
            SendMessageW(m_procs, LVM_INSERTITEMW, 0, reinterpret_cast<LPARAM>(&it));
            for (int c = 1; c < 5; ++c) {
                LVITEMW sub{};
                sub.iSubItem = c;
                sub.pszText = const_cast<wchar_t*>(cells[c].c_str());
                SendMessageW(m_procs, LVM_SETITEMTEXTW, static_cast<WPARAM>(row), reinterpret_cast<LPARAM>(&sub));
            }
            if (p.pid == keepSel) {
                LVITEMW st{};
                st.stateMask = LVIS_SELECTED | LVIS_FOCUSED;
                st.state = LVIS_SELECTED | LVIS_FOCUSED;
                SendMessageW(m_procs, LVM_SETITEMSTATE, static_cast<WPARAM>(row), reinterpret_cast<LPARAM>(&st));
            }
            ++row;
        }
        SendMessageW(m_procs, WM_SETREDRAW, TRUE, 0);
        InvalidateRect(m_procs, nullptr, TRUE);
    }
    const bool canAct = !s.processes.empty() && !m_actionBusy;
    EnableWindow(m_detach, canAct);
    EnableWindow(m_kill, canAct);
    EnableWindow(m_killOne, canAct && SelectedPid() != 0);

    RefreshLog();
}

void AgentWindow::RefreshLog() {
    std::vector<std::string> lines;
    bool truncated = false;
    const uint64_t next = m_model.LogSince(m_logSeq, lines, truncated);
    if (lines.empty() && !truncated) return;
    m_logSeq = next;

    const int countBefore = static_cast<int>(SendMessageW(m_log, LB_GETCOUNT, 0, 0));
    RECT rc{};
    GetClientRect(m_log, &rc);
    const int itemH = std::max(1, static_cast<int>(SendMessageW(m_log, LB_GETITEMHEIGHT, 0, 0)));
    const int visible = std::max(1, static_cast<int>(rc.bottom - rc.top) / itemH);
    const int top = static_cast<int>(SendMessageW(m_log, LB_GETTOPINDEX, 0, 0));
    const bool atBottom = truncated || countBefore == 0 || top + visible >= countBefore;

    SendMessageW(m_log, WM_SETREDRAW, FALSE, 0);
    if (truncated) {
        SendMessageW(m_log, LB_RESETCONTENT, 0, 0);
        m_logMaxWidth = 0;
    }
    HDC dc = GetDC(m_log);
    HGDIOBJ old = SelectObject(dc, m_font);
    for (const auto& line : lines) {
        const std::wstring wl = Widen(line);
        SendMessageW(m_log, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(wl.c_str()));
        SIZE sz{};
        if (GetTextExtentPoint32W(dc, wl.c_str(), static_cast<int>(wl.size()), &sz)) {
            m_logMaxWidth = std::max(m_logMaxWidth, static_cast<int>(sz.cx) + Scale(8));
        }
    }
    SelectObject(dc, old);
    ReleaseDC(m_log, dc);
    while (SendMessageW(m_log, LB_GETCOUNT, 0, 0) > 2000) SendMessageW(m_log, LB_DELETESTRING, 0, 0);
    SendMessageW(m_log, LB_SETHORIZONTALEXTENT, m_logMaxWidth, 0);
    if (atBottom) {
        const int count = static_cast<int>(SendMessageW(m_log, LB_GETCOUNT, 0, 0));
        SendMessageW(m_log, LB_SETTOPINDEX, std::max(0, count - visible), 0);
    }
    SendMessageW(m_log, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(m_log, nullptr, TRUE);
}

bool AgentWindow::ConfirmExit() {
    if (!m_model.HasProcesses()) return true;
    const int r = MessageBoxW(m_hwnd,
                              L"Processes are still being debugged.\n\n"
                              L"Yes: detach (they keep running), then exit\n"
                              L"No: kill them, then exit\n"
                              L"Cancel: keep the agent running",
                              L"ValkyrieDbg Agent", MB_YESNOCANCEL | MB_ICONWARNING | MB_DEFBUTTON1);
    if (r == IDCANCEL) return false;
    if (m_actionThread.joinable()) m_actionThread.join();
    // Bounded wait: never leave the user with a window that won't close.
    struct Done {
        std::mutex mtx;
        std::condition_variable cv;
        bool done = false;
    };
    auto state = std::make_shared<Done>();
    const bool kill = (r == IDNO);
    std::thread t([this, state, kill] {
        kill ? m_session.Terminate() : m_session.Detach();
        std::lock_guard<std::mutex> lk(state->mtx);
        state->done = true;
        state->cv.notify_all();
    });
    std::unique_lock<std::mutex> lk(state->mtx);
    if (state->cv.wait_for(lk, std::chrono::seconds(5), [&] { return state->done; })) {
        lk.unlock();
        t.join();
    } else {
        lk.unlock();
        t.detach(); // Session::Stop() releases a RunOnDebugThread() waiter (it waits on m_shutdown too)
    }
    return true;
}

INT_PTR CALLBACK AgentWindow::OptionsProc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp) {
    auto* self = reinterpret_cast<AgentWindow*>(GetWindowLongPtrW(dlg, DWLP_USER));
    switch (msg) {
    case WM_INITDIALOG:
        SetWindowLongPtrW(dlg, DWLP_USER, lp);
        self = reinterpret_cast<AgentWindow*>(lp);
        SetDlgItemInt(dlg, IDC_OPT_PORT, self->m_port.load(), FALSE);
        SendDlgItemMessageW(dlg, IDC_OPT_PORT, EM_LIMITTEXT, 5, 0);
        return TRUE;
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK) {
            BOOL ok = FALSE;
            const UINT v = GetDlgItemInt(dlg, IDC_OPT_PORT, &ok, FALSE);
            if (!ok || v < 1 || v > 65535) {
                MessageBoxW(dlg, L"Enter a port between 1 and 65535.", L"ValkyrieDbg Agent", MB_OK | MB_ICONWARNING);
                return TRUE;
            }
            const auto port = static_cast<uint16_t>(v);
            WriteIniPort(port);
            const AgentStatusSnapshot s = self->m_model.Snapshot();
            if (port != self->m_port.load() || !s.listening) {
                self->m_model.Log("Switching to port " + std::to_string(port));
                self->RequestRestart(port);
            }
            EndDialog(dlg, IDOK);
            return TRUE;
        }
        if (LOWORD(wp) == IDCANCEL) {
            EndDialog(dlg, IDCANCEL);
            return TRUE;
        }
        break;
    default:
        break;
    }
    return FALSE;
}

void AgentWindow::ShowOptions() {
    if (m_model.Snapshot().clientConnected) {
        MessageBoxW(m_hwnd, L"A debugger is connected. Disconnect it before changing the port.", L"ValkyrieDbg Agent",
                    MB_OK | MB_ICONINFORMATION);
        return;
    }
    DialogBoxParamW(m_inst, MAKEINTRESOURCEW(IDD_OPTIONS), m_hwnd, &AgentWindow::OptionsProc,
                    reinterpret_cast<LPARAM>(this));
}

void AgentWindow::CopyConnectionInfo() {
    m_addresses = LocalIPv4Addresses();
    const std::string port = std::to_string(m_port.load());
    std::string t = "ValkyrieDbg agent " + std::string(kValkyrieVersion) + " (" + m_hostLine + ") on port " + port + "\r\n";
    t += "  Same machine / WSL2 / Wine:  127.0.0.1:" + port + "\r\n";
    for (const auto& a : m_addresses) t += "  Network:                    " + a + ":" + port + "\r\n";
    t += "  Android over adb:           adb forward tcp:" + port + " tcp:" + port + "   then 127.0.0.1:" + port + "\r\n";
    if (CopyToClipboard(m_hwnd, Widen(t))) m_model.Log("Connection info copied to the clipboard");
    Refresh();
}

void AgentWindow::CopyLog() {
    std::vector<std::string> lines;
    bool truncated = false;
    m_model.LogSince(0, lines, truncated);
    std::string t;
    for (const auto& l : lines) t += l + "\r\n";
    CopyToClipboard(m_hwnd, Widen(t));
}

void AgentWindow::ShowAbout() {
    std::string t = "ValkyrieDbg Agent " + std::string(kValkyrieVersion) + "\nProtocol v" + std::to_string(kProtocolVersion) +
                    "\n" + m_hostLine + ", pid " + std::to_string(m_host.pid) + "\n\n" + AgentUsageText();
    MessageBoxW(m_hwnd, Widen(t).c_str(), L"About ValkyrieDbg Agent", MB_OK | MB_ICONINFORMATION);
}

LRESULT AgentWindow::HandleMessage(UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE:
        CreateControls();
        Layout();
        Refresh();
        SetTimer(m_hwnd, kRefreshTimer, 1000, nullptr);
        return 0;
    case WM_SIZE:
        Layout();
        return 0;
    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
        mmi->ptMinTrackSize.x = Scale(560);
        mmi->ptMinTrackSize.y = Scale(420);
        return 0;
    }
    case WM_APP_REFRESH:
        m_refreshPosted = false;
        Refresh();
        return 0;
    case WM_TIMER:
        if (wp == kRefreshTimer) Refresh();
        return 0;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDM_EXIT:
            PostMessageW(m_hwnd, WM_CLOSE, 0, 0);
            return 0;
        case IDM_OPTIONS: ShowOptions(); return 0;
        case IDM_COPYINFO: CopyConnectionInfo(); return 0;
        case IDM_COPYLOG: CopyLog(); return 0;
        case IDM_CLEARLOG:
            m_model.ClearLog();
            SendMessageW(m_log, LB_RESETCONTENT, 0, 0);
            m_logMaxWidth = 0;
            return 0;
        case IDM_ABOUT: ShowAbout(); return 0;
        case IDC_RETRY:
            m_model.Log("Retrying port " + std::to_string(m_port.load()));
            RequestRestart(m_port.load());
            return 0;
        case IDC_KILLONE:
        case IDM_CTX_KILLONE:
            ConfirmKillSelected();
            return 0;
        case IDC_DETACH:
        case IDC_KILL: {
            const bool kill = LOWORD(wp) == IDC_KILL;
            const size_t n = m_model.Snapshot().processes.size();
            const std::wstring q = (kill ? L"Kill " : L"Detach from ") + std::to_wstring(n) +
                                   L" debugged process(es)?" +
                                   (kill ? L"" : L" They keep running without breakpoints.") +
                                   L"\n\nA connected Visual Studio debugging session ends.";
            if (MessageBoxW(m_hwnd, q.c_str(), L"ValkyrieDbg Agent", MB_OKCANCEL | MB_ICONWARNING) == IDOK) {
                StartSessionAction(kill);
                Refresh();
            }
            return 0;
        }
        default:
            break;
        }
        break;
    case WM_NOTIFY: {
        const auto* hdr = reinterpret_cast<const NMHDR*>(lp);
        if (hdr->hwndFrom == m_procs) {
            if (hdr->code == LVN_ITEMCHANGED) {
                EnableWindow(m_killOne, !m_actionBusy && SelectedPid() != 0);
            } else if (hdr->code == NM_RCLICK && SelectedPid() != 0 && !m_actionBusy) {
                POINT pt{};
                GetCursorPos(&pt);
                HMENU menu = CreatePopupMenu();
                AppendMenuW(menu, MF_STRING, IDM_CTX_KILLONE, L"&Kill process");
                TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, m_hwnd, nullptr);
                DestroyMenu(menu);
            }
        }
        break;
    }
    case WM_INITMENUPOPUP:
        EnableMenuItem(GetMenu(m_hwnd), IDM_OPTIONS,
                       MF_BYCOMMAND | (m_model.Snapshot().clientConnected ? MF_GRAYED : MF_ENABLED));
        return 0;
    case WM_CLOSE:
        if (ConfirmExit()) DestroyWindow(m_hwnd);
        return 0;
    case WM_DESTROY:
        KillTimer(m_hwnd, kRefreshTimer);
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(m_hwnd, msg, wp, lp);
}

int AgentWindow::Run(HINSTANCE inst, uint16_t iniPort, bool portFromArgs) {
    m_inst = inst;
    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = &AgentWindow::WndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512)) /* IDC_ARROW */;
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = kWindowClass;
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(IDI_AGENT));
    wc.hIconSm = static_cast<HICON>(LoadImageW(inst, MAKEINTRESOURCEW(IDI_AGENT), IMAGE_ICON,
                                               GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0));
    if (!RegisterClassExW(&wc)) return 1;

    m_model.SetOnChange([this] { Poke(); });
    m_model.Log("ValkyrieDbg agent " + std::string(kValkyrieVersion) + " started: " + m_hostLine + ", pid " +
                std::to_string(m_host.pid));
    if (!portFromArgs && iniPort != 0) m_model.Log("Port " + std::to_string(iniPort) + " from ValkAgent.ini");

    HWND hwnd = CreateWindowExW(0, kWindowClass, L"ValkyrieDbg Agent", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                                CW_USEDEFAULT, CW_USEDEFAULT, 0, 0, nullptr, nullptr, inst, this);
    if (!hwnd) return 1;
    SetWindowPos(hwnd, nullptr, 0, 0, Scale(900), Scale(600), SWP_NOMOVE | SWP_NOZORDER);
    ShowWindow(hwnd, SW_SHOWNORMAL);
    UpdateWindow(hwnd);

    m_session.Start();
    m_serverThread = std::thread([this] { ServerLoop(); });

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(m_hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    m_hwnd = nullptr; // no more PostMessage to a dead window
    StopServerThread();
    if (m_actionThread.joinable()) m_actionThread.join();
    m_profiler.OnClientDisconnected();
    m_session.Stop();
    return 0;
}

} // namespace

int RunAgentGui(const AgentArgs& args) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        MessageBoxW(nullptr, L"WSAStartup failed.", L"ValkyrieDbg Agent", MB_OK | MB_ICONERROR);
        return 1;
    }
    const uint16_t iniPort = ReadIniPort();
    const uint16_t port = args.portGiven ? args.port : (iniPort ? iniPort : kDefaultAgentPort);
    int rc = 0;
    {
        auto window = std::make_unique<AgentWindow>(port);
        rc = window->Run(GetModuleHandleW(nullptr), iniPort, args.portGiven);
    }
    WSACleanup();
    return rc;
}

} // namespace wdbg
