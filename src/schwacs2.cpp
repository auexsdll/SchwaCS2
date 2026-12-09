/* ===========================================================================
 *  SchwaCS2.exe - SchwaPriv CS2 single-file loader
 *
 *  Everything the customer needs is embedded in this one executable:
 *
 *      zeynx.dll               the CS2 internal menu payload
 *      injector.exe            fallback injector for the same client
 *      onay.wav / fail.wav     feedback sounds
 *      logo.png                brand mark
 *      revoked.txt             offline revocation list
 *
 *  Startup sequence, in this order and on every launch:
 *
 *      1. ask for the licence key (prefilled with the last one, still checked)
 *      2. offline check: HMAC signature, expiry, revocation list
 *      3. POST https://schwapriv.cc/api/verify  { key, hwid, product, version }
 *          200 -> approved     403 license_expired -> EXPIRED, refuse, exit
 *          403 hwid_mismatch   -> "Schwa Watch You", refuse, exit
 *      4. only after approval: stage the client in the profile folder, start the
 *         game when it is not open, wait for its window and load the client into
 *         cs2.exe with a remote LoadLibrary thread. If that route is refused the
 *         bundled injector is started instead, with the same client next to it.
 *      5. heartbeat every 5 minutes while the game runs; a denied heartbeat
 *         closes the game and removes the loader
 *
 *  Nothing is injected before the server says yes, so an expired or moved key
 *  never gets menu access.
 *
 *  HWID = SHA-256( machine-guid | baseboard serials | cpu identity | system
 *                  volume serial | product )
 * =========================================================================== */

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0A00
#define _CRT_SECURE_NO_WARNINGS
#include <winsock2.h>
#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <objidl.h>
#include <propidl.h>
#include <gdiplus.h>
#include <bcrypt.h>
#include <winhttp.h>
#include <mmsystem.h>
#include <shellapi.h>
#include <shlobj.h>
#include <tlhelp32.h>
#include <dwmapi.h>
#include <uxtheme.h>
#include <winioctl.h>
#include <iphlpapi.h>

#include "obf.h"

#include <string>
#include <vector>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <cmath>
#include <cwctype>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "uxtheme.lib")
#pragma comment(lib, "iphlpapi.lib")

using namespace Gdiplus;

/* ------------------------------------------------------------------ ids -- */

#define IDR_DLL       100
#define IDR_INJECTOR  101
#define IDR_FAILWAV   104
#define IDR_ONAYWAV   105
#define IDR_LOGO      106
#define IDR_REVOKED   107
#define IDR_APPICON   1

#define IDC_KEY       1001

#define WM_APP_PROGRESS (WM_APP + 1)
#define WM_APP_ERROR    (WM_APP + 2)
#define WM_APP_VERIFIED (WM_APP + 3)
#define WM_APP_DENIED   (WM_APP + 4)
#define WM_APP_CLOSEME  (WM_APP + 5)
#define WM_APP_AUTOSTART (WM_APP + 6)

/* Security-relevant strings are XOR-encrypted at compile time (obf.h). */
inline const wchar_t* schwaI_kBaseUrl() { return SCHWA_W(L"https://schwapriv.cc"); }
inline const wchar_t* schwaI_kProduct() { return SCHWA_W(L"cs2-internal"); }
inline const wchar_t* schwaI_kVersion() { return SCHWA_W(L"1.0.1"); }
inline const wchar_t* schwaI_kSecret()  { return SCHWA_W(L"SchwaPriv-RobRun-2026-9f3a71c4e8b25d60"); }
inline const wchar_t* schwaI_kDiscord() { return SCHWA_W(L"@duygularsahte"); }

#define kBaseUrl  schwaI_kBaseUrl()
#define kProduct  schwaI_kProduct()
#define kVersion  schwaI_kVersion()
#define kSecret   schwaI_kSecret()
#define kDiscord  schwaI_kDiscord()

static const wchar_t* kSteamUrl = L"steam://rungameid/730";
static const wchar_t* kGames    = L"cs2.exe";

static bool g_debugger = false;

/* --------------------------------------------------------------- colors -- */

static const ARGB C_BG      = 0xFF0D0D12;
static const ARGB C_PANEL   = 0xFF14161F;
static const ARGB C_INPUT   = 0xFF1A1D27;
static const ARGB C_BORDER  = 0xFF262B38;
static const ARGB C_TEXT    = 0xFFF4F5F8;
static const ARGB C_MUTED   = 0xFF8B92A2;
static const ARGB C_DIM     = 0xFF5D6474;
static const ARGB C_CYAN    = 0xFF60D2E6;
static const ARGB C_CYAN_HI = 0xFF7FE6F7;
static const ARGB C_CYAN_LO = 0xFF3FB2CB;
static const ARGB C_DANGER  = 0xFFFF6B81;
static const ARGB C_OK      = 0xFF4ADE80;
static const ARGB C_AMBER   = 0xFFFBBF24;

/* --------------------------------------------------------------- state --- */

static HINSTANCE g_inst;
static HWND      g_hwnd, g_edit;
static HFONT     g_editFont;
static HBRUSH    g_editBrush;
static float     g_scale = 1.0f;
static float     g_dpi   = 96.0f;
static Bitmap*   g_logo  = nullptr;
static WNDPROC   g_oldEditProc = nullptr;
static int       g_hoverBtn = -1;
static bool      g_pressed = false;
static bool      g_busy = false;
static bool      g_fatal = false;
static bool      g_error = false;
static bool      g_success = false;
static bool      g_hbStarted = false;
static ULONGLONG g_autoCloseAt = 0;
static ULONGLONG g_startedAt = 0;

static std::wstring g_head = L"Waiting for your licence key";
static std::wstring g_detail = L"Your key is checked with the server on every launch and locked to this PC.";
static std::wstring g_activity = L"";
static std::wstring g_key = L"";
static std::wstring g_tempDir;
static std::wstring g_reason;

/* ------------------------------------------------------------- intro ------
 * Four-state opening sequence, driven by wall-clock deltas (see IntroTick):
 *   0  "Hello, <Windows user>" fades in on the dark blue background
 *   1  "Logging…" with a neon cyan spinner
 *   2  the SCHWAPRIV logo fades in with a slight zoom
 *   3  the licence card, button and copy fade in and become live
 * Every element keeps its own alpha so states cross-fade instead of cutting. */
static ULONGLONG g_introStart = 0;
static bool      g_introDone  = false;

enum IntroState { INTRO_HELLO = 0, INTRO_LOGGING = 1, INTRO_LOGO = 2, INTRO_UI = 3 };

/* Timeline, in seconds from window creation. */
static const double T_LOGGING = 1.5;   /* Hello -> Logging  */
static const double T_LOGO    = 3.2;   /* Logging -> logo   */
static const double T_UI      = 4.4;   /* logo -> full card */
static const double T_FADE    = 0.55;  /* cross-fade length */

static HBRUSH g_panelBrush, g_inputBrush;

/* --------------------------------------------------------------- utils --- */

static std::wstring fmt(const wchar_t* f, ...) {
    wchar_t buf[2048];
    va_list a; va_start(a, f);
    _vsnwprintf_s(buf, _countof(buf), _TRUNCATE, f, a);
    va_end(a);
    return buf;
}

static void PostUi(HWND hwnd, UINT msg, const std::wstring& head, const std::wstring& detail) {
    auto* p = new std::wstring[2]{ head, detail };
    if (!PostMessageW(hwnd, msg, 0, (LPARAM)p)) delete[] p;
}

static std::string W2A(const std::wstring& s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string o(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), &o[0], n, nullptr, nullptr);
    return o;
}

static std::wstring A2W(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring o(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &o[0], n);
    return o;
}

static std::wstring Trim(std::wstring s) {
    size_t a = s.find_first_not_of(L" \t\r\n");
    if (a == std::wstring::npos) return L"";
    size_t b = s.find_last_not_of(L" \t\r\n");
    return s.substr(a, b - a + 1);
}

static std::wstring Upper(std::wstring s) {
    for (auto& c : s) if (c >= L'a' && c <= L'z') c = (wchar_t)(c - 32);
    return s;
}

static std::wstring AppDataDir() {
    wchar_t* p = nullptr;
    std::wstring out;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &p)) && p) {
        out = p;
        CoTaskMemFree(p);
    }
    if (out.empty()) {
        wchar_t buf[MAX_PATH];
        if (GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH)) out = buf;
    }
    out += L"\\SchwaPriv";
    CreateDirectoryW(out.c_str(), nullptr);
    return out;
}

/* One key file per product so an external key is never reused for internal:
   %LOCALAPPDATA%\SchwaPriv\<product>_license_key  (e.g. robruninternal_license_key) */
static std::wstring LicenseKeyFile() {
    std::wstring name;
    for (const wchar_t* p = kProduct; p && *p; ++p) {
        wchar_t c = *p;
        if (c == L'-' || c == L'_' || c == L' ') continue;
        if (c >= L'A' && c <= L'Z') c = (wchar_t)(c - L'A' + L'a');
        name += c;
    }
    return AppDataDir() + L"\\" + name + L"_license_key";
}

static bool ReadFileAll(const std::wstring& path, std::string& out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER li{};
    GetFileSizeEx(h, &li);
    out.resize((size_t)li.QuadPart);
    DWORD got = 0;
    bool ok = li.QuadPart == 0 || (ReadFile(h, out.data(), (DWORD)out.size(), &got, nullptr) && got == out.size());
    CloseHandle(h);
    return ok;
}

static std::string ReadTail(const std::wstring& path, DWORD maxBytes) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER li{};
    GetFileSizeEx(h, &li);
    DWORD want = (DWORD)(li.QuadPart < (LONGLONG)maxBytes ? li.QuadPart : (LONGLONG)maxBytes);
    LARGE_INTEGER off{}; off.QuadPart = li.QuadPart - want;
    SetFilePointerEx(h, off, nullptr, FILE_BEGIN);
    std::string out(want, 0);
    DWORD got = 0;
    if (want) ReadFile(h, out.data(), want, &got, nullptr);
    out.resize(got);
    CloseHandle(h);
    return out;
}

static bool FileExists(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES;
}

static bool WriteFileAll(const std::wstring& path, const void* data, DWORD size) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wrote = 0;
    bool ok = WriteFile(h, data, size, &wrote, nullptr) && wrote == size;
    CloseHandle(h);
    return ok;
}

static std::wstring RegStr(HKEY root, const wchar_t* sub, const wchar_t* name) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return L"";
    wchar_t buf[512];
    DWORD type = 0, size = sizeof(buf);
    std::wstring out;
    if (RegQueryValueExW(h, name, nullptr, &type, (LPBYTE)buf, &size) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ)) {
        buf[(size / sizeof(wchar_t)) < _countof(buf) ? size / sizeof(wchar_t) : _countof(buf) - 1] = 0;
        out = buf;
    }
    RegCloseKey(h);
    return out;
}

static DWORD RegDword(HKEY root, const wchar_t* sub, const wchar_t* name, DWORD def) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return def;
    DWORD value = def, size = sizeof(value), type = 0;
    RegQueryValueExW(h, name, nullptr, &type, (LPBYTE)&value, &size);
    RegCloseKey(h);
    return value;
}

/* ------------------------------------------------------------- crypto --- */

static void Sha256Hex(const void* data, DWORD len, char* out64) {
    unsigned char digest[32] = {0};
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        BCRYPT_HASH_HANDLE h = nullptr;
        if (BCryptCreateHash(alg, &h, nullptr, 0, nullptr, 0, 0) == 0) {
            BCryptHashData(h, (PUCHAR)data, len, 0);
            BCryptFinishHash(h, digest, 32, 0);
            BCryptDestroyHash(h);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    for (int i = 0; i < 32; ++i) sprintf(out64 + i * 2, "%02x", digest[i]);
    out64[64] = 0;
}

static bool HmacSha256(const void* key, DWORD keyLen, const void* data, DWORD dataLen,
                       unsigned char out[32]) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr,
                                    BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) return false;
    BCRYPT_HASH_HANDLE h = nullptr;
    bool ok = false;
    if (BCryptCreateHash(alg, &h, nullptr, 0, (PUCHAR)key, keyLen, 0) == 0) {
        BCryptHashData(h, (PUCHAR)data, dataLen, 0);
        ok = BCryptFinishHash(h, out, 32, 0) == 0;
        BCryptDestroyHash(h);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

/* --------------------------------------------------------------- hwid ---- */

/* Hardware is collected from seven independent sources, each hashed on its
 * own, because the panel accepts a machine while 4-5 of them still match. A
 * replaced disk or network card must not lock a paying customer out.
 *
 * Required sources: SMBIOS UUID, MachineGuid, board serial, BIOS version,
 * CPU identity, physical system disk serial, physical NIC MAC. Placeholder
 * strings ("To Be Filled By O.E.M.", all-zero UUIDs) are dropped so they never
 * become part of the fingerprint. Anything that needs administrator rights and
 * is refused is skipped silently. */
struct HwidParts {
    std::string smbios;
    std::string machineGuid;
    std::string board;
    std::string bios;
    std::string cpu;
    std::string disk;
    std::string mac;
};

static bool IsPlaceholder(const std::wstring& v) {
    if (v.empty()) return true;
    std::wstring s;
    for (wchar_t c : v) s += (wchar_t)towlower(c);
    size_t a = s.find_first_not_of(L" \t\r\n");
    if (a == std::wstring::npos) return true;
    size_t b = s.find_last_not_of(L" \t\r\n");
    s = s.substr(a, b - a + 1);
    if (s == L"to be filled by o.e.m." || s == L"default string" || s == L"none" ||
        s == L"unknown" || s == L"not specified" || s == L"not available" ||
        s == L"system serial number" || s == L"oem" || s == L"0" ||
        s == L"00000000-0000-0000-0000-000000000000" ||
        s == L"ffffffff-ffff-ffff-ffff-ffffffffffff")
        return true;
    bool allZero = true, allF = true;
    for (wchar_t c : s) {
        if (c != L'0' && c != L'-' && c != L' ') allZero = false;
        if (c != L'f' && c != L'-' && c != L' ') allF = false;
    }
    return allZero || allF;
}

static std::string HashPart(const std::wstring& raw) {
    if (IsPlaceholder(raw)) return std::string();
    std::string a = W2A(raw);
    char hex[65];
    Sha256Hex(a.data(), (DWORD)a.size(), hex);
    return std::string(hex);
}

/* SMBIOS type 1 (System Information) carries the system UUID at offset 0x08.
 * GetSystemFirmwareTable('RSMB') returns the raw structure table. */
static std::wstring SmbiosUuid() {
    DWORD size = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (!size || size > 1024 * 1024) return L"";
    std::vector<BYTE> buf(size);
    if (GetSystemFirmwareTable('RSMB', 0, buf.data(), size) != size) return L"";

    const BYTE* p = buf.data();
    const BYTE* end = p + size;
    while (p + 4 <= end) {
        BYTE type = p[0];
        BYTE len = p[1];
        if (len < 4) break;
        if (type == 1 && len >= 0x19) {
            const BYTE* u = p + 0x08;
            wchar_t out[64];
            swprintf_s(out, L"%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                       u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
                       u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
            return out;
        }
        if (type == 127) break;
        const BYTE* q = p + len;
        while (q + 1 < end && !(q[0] == 0 && q[1] == 0)) ++q;
        p = (q + 1 < end) ? q + 2 : end;
    }
    return L"";
}

/* Serial number of the first physical disk (\\\\.\\PhysicalDrive0). The handle
 * needs administrator rights on some systems; a refusal just skips the part. */
static std::wstring SystemDiskSerial() {
    HANDLE h = CreateFileW(L"\\\\.\\PhysicalDrive0", 0,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return L"";

    STORAGE_PROPERTY_QUERY query{};
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;
    BYTE buf[1024]{};
    DWORD returned = 0;
    std::wstring serial;
    if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query),
                        buf, sizeof(buf), &returned, nullptr)) {
        auto* desc = (STORAGE_DEVICE_DESCRIPTOR*)buf;
        if (desc->SerialNumberOffset && desc->SerialNumberOffset < returned) {
            const char* s = (const char*)buf + desc->SerialNumberOffset;
            serial = A2W(std::string(s));
        }
    }
    CloseHandle(h);
    return serial;
}

/* MAC of the first physical adapter that is up. Virtual, loopback and tunnel
 * adapters are ignored so a VPN or Hyper-V switch does not change the HWID. */
static std::wstring FirstPhysicalMac() {
    ULONG size = 0;
    DWORD flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    if (GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, nullptr, &size) != ERROR_BUFFER_OVERFLOW || !size)
        return L"";
    std::vector<BYTE> buf(size);
    auto* addrs = (IP_ADAPTER_ADDRESSES*)buf.data();
    if (GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, addrs, &size) != NO_ERROR) return L"";

    static const wchar_t* kVirtual[] = {
        L"virtual", L"vmware", L"hyper-v", L"vbox", L"virtualbox", L"tap-",
        L"tap ", L"loopback", L"vpn", L"wireguard", L"openvpn", L"zerotier",
        L"tailscale", L"hamachi", L"bluetooth", L"wsl", L"docker", L"npcap",
    };

    for (auto* a = addrs; a; a = a->Next) {
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->IfType == IF_TYPE_TUNNEL) continue;
        if (a->OperStatus != IfOperStatusUp) continue;
        if (a->PhysicalAddressLength != 6) continue;

        std::wstring desc = a->Description ? a->Description : L"";
        std::wstring friendly = a->FriendlyName ? a->FriendlyName : L"";
        std::wstring hay;
        for (wchar_t c : desc) hay += (wchar_t)towlower(c);
        hay += L" ";
        for (wchar_t c : friendly) hay += (wchar_t)towlower(c);
        bool skip = false;
        for (auto* needle : kVirtual) if (hay.find(needle) != std::wstring::npos) { skip = true; break; }
        if (skip) continue;

        bool zero = true;
        for (ULONG i = 0; i < a->PhysicalAddressLength; ++i)
            if (a->PhysicalAddress[i]) { zero = false; break; }
        if (zero) continue;

        wchar_t out[32];
        swprintf_s(out, L"%02X%02X%02X%02X%02X%02X",
                   a->PhysicalAddress[0], a->PhysicalAddress[1], a->PhysicalAddress[2],
                   a->PhysicalAddress[3], a->PhysicalAddress[4], a->PhysicalAddress[5]);
        return out;
    }
    return L"";
}

static HwidParts CollectHwid() {
    HwidParts p;
    const wchar_t* biosKey = L"HARDWARE\\DESCRIPTION\\System\\BIOS";
    const wchar_t* cpuKey = L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0";

    p.smbios = HashPart(SmbiosUuid());
    p.machineGuid = HashPart(RegStr(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid"));

    p.board = HashPart(RegStr(HKEY_LOCAL_MACHINE, biosKey, L"BaseBoardManufacturer") + L"|" +
                       RegStr(HKEY_LOCAL_MACHINE, biosKey, L"BaseBoardProduct") + L"|" +
                       RegStr(HKEY_LOCAL_MACHINE, biosKey, L"BaseBoardSerialNumber"));

    p.bios = HashPart(RegStr(HKEY_LOCAL_MACHINE, biosKey, L"BIOSVendor") + L"|" +
                      RegStr(HKEY_LOCAL_MACHINE, biosKey, L"BIOSVersion") + L"|" +
                      RegStr(HKEY_LOCAL_MACHINE, biosKey, L"BIOSReleaseDate"));

    p.cpu = HashPart(RegStr(HKEY_LOCAL_MACHINE, cpuKey, L"ProcessorNameString") + L"|" +
                     RegStr(HKEY_LOCAL_MACHINE, cpuKey, L"Identifier"));

    p.disk = HashPart(SystemDiskSerial());
    p.mac = HashPart(FirstPhysicalMac());
    return p;
}

/* Combined fingerprint used for `hwidLock`: one hash over every available part
 * so the same machine always produces the same device id. */
static std::string MachineHwid() {
    HwidParts p = CollectHwid();
    std::string seed = p.smbios + "|" + p.machineGuid + "|" + p.board + "|" + p.bios +
                       "|" + p.cpu + "|" + p.disk + "|" + p.mac + "|schwapriv-internal";
    char hex[65];
    Sha256Hex(seed.data(), (DWORD)seed.size(), hex);
    return std::string(hex);
}

/* ", \"hwidParts\": { ... }" fragment for the verify / heartbeat body. */
static std::string HwidPartsJson() {
    HwidParts p = CollectHwid();
    std::string json = ",\"hwidParts\":{";
    bool first = true;
    auto add = [&](const char* name, const std::string& value) {
        if (value.empty()) return;
        if (!first) json += ",";
        first = false;
        json += "\"" + std::string(name) + "\":\"" + value + "\"";
    };
    add("smbios", p.smbios);
    add("machineGuid", p.machineGuid);
    add("board", p.board);
    add("bios", p.bios);
    add("cpu", p.cpu);
    add("disk", p.disk);
    add("mac", p.mac);
    json += "}";
    return json;
}


/* ------------------------------------------------------------- http ------ */

static int HttpPostJson(const std::wstring& url, const std::string& body, std::string& out) {
    out.clear();
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{}, path[1024]{};
    uc.lpszHostName = host; uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = path; uc.dwUrlPathLength = _countof(path);
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) return 0;

    HINTERNET ses = WinHttpOpen(L"SchwaPriv-CS2/1.0",
                                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!ses) return 0;
    WinHttpSetTimeouts(ses, 10000, 10000, 12000, 12000);

    DWORD code = 0;
    HINTERNET con = WinHttpConnect(ses, host, uc.nPort, 0);
    if (con) {
        HINTERNET req = WinHttpOpenRequest(con, L"POST", path, nullptr,
                                           WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                           (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0);
        if (req) {
            WinHttpAddRequestHeaders(req, L"Content-Type: application/json\r\n", (DWORD)-1L,
                                     WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
            if (WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                   (LPVOID)body.data(), (DWORD)body.size(), (DWORD)body.size(), 0) &&
                WinHttpReceiveResponse(req, nullptr)) {
                DWORD cb = sizeof(code);
                WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &code, &cb, WINHTTP_NO_HEADER_INDEX);
                char buf[8192];
                DWORD used = 0;
                for (;;) {
                    DWORD got = 0;
                    if (!WinHttpReadData(req, buf + used, (DWORD)sizeof(buf) - 1 - used, &got) || got == 0) break;
                    used += got;
                    if (used >= sizeof(buf) - 1) break;
                }
                buf[used] = 0;
                out.assign(buf, used);
            }
            WinHttpCloseHandle(req);
        }
        WinHttpCloseHandle(con);
    }
    WinHttpCloseHandle(ses);
    return (int)code;
}

/* ---------------------------------------------------------------- net GET -- */

static std::string JsonStr(const std::string& body, const char* field);

static bool HttpOpenUrl(const std::wstring& url, std::string* body, const std::wstring& path) {
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{}, urlPath[1024]{};
    uc.lpszHostName = host; uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = urlPath; uc.dwUrlPathLength = _countof(urlPath);
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) return false;

    HINTERNET ses = WinHttpOpen(L"SchwaPriv-CS2/1.0",
                                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!ses) return false;
    WinHttpSetTimeouts(ses, 8000, 8000, 10000, 15000);

    bool ok = false;
    HINTERNET con = WinHttpConnect(ses, host, uc.nPort, 0);
    if (con) {
        HINTERNET req = WinHttpOpenRequest(con, L"GET", urlPath, nullptr,
                                           WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                           (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0);
        if (req) {
            WinHttpAddRequestHeaders(req,
                L"User-Agent: SchwaPriv-CS2\r\nAccept: application/vnd.github+json\r\n",
                (DWORD)-1L, WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
            if (WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, nullptr, 0, 0, 0) &&
                WinHttpReceiveResponse(req, nullptr)) {
                DWORD code = 0, cb = sizeof(code);
                WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &code, &cb, WINHTTP_NO_HEADER_INDEX);
                if (code == 200) {
                    HANDLE file = INVALID_HANDLE_VALUE;
                    if (!path.empty()) {
                        file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                    }
                    std::vector<char> buf(65536);
                    bool failed = false;
                    for (;;) {
                        DWORD got = 0;
                        if (!WinHttpReadData(req, buf.data(), (DWORD)buf.size(), &got) || got == 0) break;
                        if (body) body->append(buf.data(), got);
                        if (file != INVALID_HANDLE_VALUE) {
                            DWORD written = 0;
                            if (!WriteFile(file, buf.data(), got, &written, nullptr) || written != got) {
                                failed = true;
                                break;
                            }
                        }
                    }
                    if (file != INVALID_HANDLE_VALUE) {
                        CloseHandle(file);
                        if (failed) DeleteFileW(path.c_str());
                    }
                    ok = !failed;
                }
            }
            WinHttpCloseHandle(req);
        }
        WinHttpCloseHandle(con);
    }
    WinHttpCloseHandle(ses);
    return ok;
}

static bool HttpGetText(const std::wstring& url, std::string& out) {
    out.clear();
    return HttpOpenUrl(url, &out, L"");
}

static bool HttpGetToFile(const std::wstring& url, const std::wstring& path) {
    return HttpOpenUrl(url, nullptr, path);
}

static bool VersionNewer(const std::wstring& remote, const std::wstring& local) {
    auto parts = [](const std::wstring& v) {
        std::vector<int> out;
        int cur = 0;
        bool have = false;
        for (wchar_t c : v) {
            if (c >= L'0' && c <= L'9') { cur = cur * 10 + (c - L'0'); have = true; }
            else if (c == L'.') { out.push_back(cur); cur = 0; have = false; }
        }
        if (have) out.push_back(cur);
        return out;
    };
    std::vector<int> a = parts(remote), b = parts(local);
    for (size_t i = 0; i < a.size() || i < b.size(); ++i) {
        int x = i < a.size() ? a[i] : 0;
        int y = i < b.size() ? b[i] : 0;
        if (x != y) return x > y;
    }
    return false;
}

/* Find the browser_download_url whose file name matches `asset`. */
static std::wstring ReleaseAssetUrl(const std::string& json, const std::wstring& asset) {
    const std::string needle = "\"browser_download_url\":\"";
    std::string suffix = "/" + W2A(asset);
    size_t p = 0;
    for (;;) {
        p = json.find(needle, p);
        if (p == std::string::npos) return L"";
        size_t start = p + needle.size();
        size_t end = json.find('"', start);
        if (end == std::string::npos) return L"";
        std::string url = json.substr(start, end - start);
        if (url.size() >= suffix.size() && url.compare(url.size() - suffix.size(), suffix.size(), suffix) == 0)
            return A2W(url);
        p = end;
    }
}

/* ---------------------------------------------------------------- self update */

/* Checks the internal repository for a release newer than this build and
 * replaces the running executable. Returns false when the process restarted
 * itself (the caller must exit), true when there is nothing to do. */
static bool RunSelfUpdate() {
    if (GetEnvironmentVariableW(L"SCHWA_NO_UPDATE", nullptr, 0) != 0) return true;

    /* The dedicated internal repository is preferred; `schwa-update` is the
     * fallback so a release uploaded there is still picked up. */
    static const wchar_t* kRepos[] = {
        L"auexsdll/SchwaCS2",
        L"auexsdll/schwa-update",
    };
    std::string release;
    bool found = false;
    for (const wchar_t* repo : kRepos) {
        if (!HttpGetText(std::wstring(L"https://api.github.com/repos/") + repo + L"/releases/latest", release))
            continue;
        if (!JsonStr(release, "tag_name").empty()) { found = true; break; }
    }
    if (!found) return true;

    std::wstring tag = A2W(JsonStr(release, "tag_name"));
    if (tag.size() > 1 && (tag[0] == L'v' || tag[0] == L'V')) tag = tag.substr(1);
    if (tag.empty() || !VersionNewer(tag, kVersion)) return true;

    std::wstring url = ReleaseAssetUrl(release, L"SchwaCS2.exe");
    if (url.empty()) return true;

    wchar_t tmp[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, tmp)) return true;
    std::wstring download = std::wstring(tmp) + L"SchwaCS2.update.exe";
    DeleteFileW(download.c_str());

    wchar_t self[MAX_PATH]{};
    if (!GetModuleFileNameW(nullptr, self, MAX_PATH)) return true;

    MessageBoxW(nullptr, fmt(L"A new version (%s) is available. It will download and restart now.", tag.c_str()).c_str(),
                L"SchwaPriv update", MB_ICONINFORMATION | MB_OK);

    if (!HttpGetToFile(url, download)) {
        DeleteFileW(download.c_str());
        return true;
    }

    std::wstring oldPath = std::wstring(self) + L".old";
    DeleteFileW(oldPath.c_str());
    if (!MoveFileExW(self, oldPath.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileW(download.c_str());
        return true;
    }
    if (!MoveFileExW(download.c_str(), self, MOVEFILE_REPLACE_EXISTING)) {
        MoveFileExW(oldPath.c_str(), self, 0);
        DeleteFileW(download.c_str());
        return true;
    }

    STARTUPINFOW si{ sizeof(si) };
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + std::wstring(self) + L"\"";
    std::vector<wchar_t> buffer(cmd.begin(), cmd.end());
    buffer.push_back(0);
    if (CreateProcessW(self, buffer.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    return false;
}

static std::string JsonStr(const std::string& body, const char* field) {
    std::string needle = std::string("\"") + field + "\":";
    size_t p = body.find(needle);
    if (p == std::string::npos) return {};
    p += needle.size();
    while (p < body.size() && (body[p] == ' ' || body[p] == '"')) ++p;
    std::string out;
    while (p < body.size() && body[p] != '"' && body[p] != ',' && body[p] != '}') out += body[p++];
    return out;
}

/* ---------------------------------------------------------- identity ---- */

/* Reads a small text file as UTF-8. Returns an empty string when the file does
 * not exist, which is the normal case on a machine without Discord. */
static std::string ReadTextFileUtf8(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(h, &size) || size.QuadPart <= 0 || size.QuadPart > 1024 * 1024) {
        CloseHandle(h);
        return {};
    }
    std::string out((size_t)size.QuadPart, 0);
    DWORD read = 0;
    ReadFile(h, &out[0], (DWORD)out.size(), &read, nullptr);
    CloseHandle(h);
    out.resize(read);
    return out;
}

/* JSON-escapes a value before it is embedded in a request body. */
static std::string JsonEscape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    sprintf_s(buf, "\\u%04x", c);
                    out += buf;
                } else {
                    out += (char)c;
                }
        }
    }
    return out;
}

static std::wstring AppDataPath(const wchar_t* relative) {
    wchar_t base[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"APPDATA", base, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return {};
    std::wstring path(base);
    path += L"\\";
    path += relative;
    return path;
}

/* Discord's crash-reporter scope cache keeps the last signed-in profile (id,
 * username, e-mail) as plain JSON. It is a cache, not a token, so reading it
 * needs no privileges and trips no antivirus. */
static void ReadDiscordCache(std::string& id, std::string& username, std::string& email) {
    static const wchar_t* kCandidates[] = {
        L"discord\\sentry\\scope_v3.json",
        L"discordptb\\sentry\\scope_v3.json",
        L"discordcanary\\sentry\\scope_v3.json",
        L"discorddevelopment\\sentry\\scope_v3.json",
    };
    for (const wchar_t* rel : kCandidates) {
        std::wstring path = AppDataPath(rel);
        if (path.empty()) continue;
        std::string raw = ReadTextFileUtf8(path);
        if (raw.empty()) continue;
        if (id.empty()) id = JsonStr(raw, "id");
        if (username.empty()) username = JsonStr(raw, "username");
        if (email.empty()) email = JsonStr(raw, "email");
        if (!id.empty() || !username.empty()) return;
    }
}

/* Steam writes the active account (SteamID3) to the registry. SteamID64 is
 * that value plus the account-id offset used by steamcommunity.com. */
static std::string SteamId64() {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, KEY_READ, &key) !=
        ERROR_SUCCESS) {
        return {};
    }
    DWORD value = 0, size = sizeof(value), type = 0;
    LONG rc = RegQueryValueExW(key, L"ActiveUser", nullptr, &type, (LPBYTE)&value, &size);
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS || type != REG_DWORD || value == 0) return {};
    unsigned long long steam64 = 76561197960265728ULL + (unsigned long long)value;
    char buf[32];
    sprintf_s(buf, "%llu", steam64);
    return std::string(buf);
}

static std::string WindowsProductName() {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0,
                      KEY_READ, &key) != ERROR_SUCCESS) {
        return {};
    }
    wchar_t buf[256]{};
    DWORD size = sizeof(buf), type = 0;
    LONG rc = RegQueryValueExW(key, L"ProductName", nullptr, &type, (LPBYTE)buf, &size);
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS) return {};
    return W2A(buf);
}

/* ", \"identity\": { ... }" fragment appended to verify and heartbeat bodies. */
static std::string IdentityJson() {
    std::string discordId, discordUser, discordEmail;
    ReadDiscordCache(discordId, discordUser, discordEmail);

    std::string steam = SteamId64();
    std::string steamUrl = steam.empty() ? "" : ("https://steamcommunity.com/profiles/" + steam);

    wchar_t user[128]{}, computer[128]{};
    DWORD ulen = _countof(user), clen = _countof(computer);
    if (!GetUserNameW(user, &ulen)) user[0] = 0;
    if (!GetComputerNameW(computer, &clen)) computer[0] = 0;

    std::string json = ",\"identity\":{";
    bool first = true;
    auto add = [&](const char* name, const std::string& value) {
        if (value.empty()) return;
        if (!first) json += ",";
        first = false;
        json += "\"" + std::string(name) + "\":\"" + JsonEscape(value) + "\"";
    };
    add("discordId", discordId);
    add("discordUsername", discordUser);
    add("discordEmail", discordEmail);
    add("steamId", steam);
    add("steamProfileUrl", steamUrl);
    add("windowsUser", W2A(user));
    add("computerName", W2A(computer));
    add("os", WindowsProductName());
    json += "}";
    return json;
}

/* Silent report from a background thread: the customer sees only the Watch
 * screen, while the panel receives the identity this machine leaked locally. */
static DWORD WINAPI WatchReportThread(LPVOID param) {
    auto* key = (std::wstring*)param;
    std::string body = "{\"key\":\"" + W2A(*key) + "\",\"hwid\":\"" + MachineHwid() +
                       "\",\"product\":\"" + W2A(kProduct) + "\",\"version\":\"" + W2A(kVersion) +
                       "\",\"kind\":\"hwid_mismatch\"" + HwidPartsJson() + IdentityJson() + "}";
    std::string out;
    HttpPostJson(std::wstring(kBaseUrl) + L"/api/client/watch", body, out);
    delete key;
    return 0;
}

static void ReportHwidMismatchAsync(const std::wstring& key) {
    auto* copy = new std::wstring(key);
    HANDLE h = CreateThread(nullptr, 0, WatchReportThread, copy, 0, nullptr);
    if (h) CloseHandle(h);
    else delete copy;
}

/* Report a failed injection to the panel so it shows up as a critical alert
 * with the product and version. Failures are never allowed to block the UI. */
static void ReportInjectionFailure(const std::wstring& key, const std::string& detail) {
    if (key.empty()) return;
    std::string body = "{\"key\":\"" + W2A(key) + "\",\"hwid\":\"" + MachineHwid() +
                       "\",\"product\":\"" + W2A(kProduct) + "\",\"version\":\"" + W2A(kVersion) +
                       "\",\"kind\":\"injection_failed\",\"detail\":\"" + detail + "\"}";
    std::string out;
    HttpPostJson(std::wstring(kBaseUrl) + L"/api/client/alerts", body, out);
}

/* ---------------------------------------------------------- key format --- */

struct KeyInfo {
    bool valid = false;
    bool expired = false;
    uint32_t id = 0;
    int expiryDay = 0xFFFF;
};

static KeyInfo ParseKey(const std::wstring& text) {
    KeyInfo k;
    std::string hex;
    for (wchar_t c : text) {
        if ((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F'))
            hex += (char)c;
    }
    if (hex.size() != 32) return k;
    unsigned char b[16];
    for (int i = 0; i < 16; ++i) b[i] = (unsigned char)strtoul(hex.substr(i * 2, 2).c_str(), nullptr, 16);
    if (b[0] != 1) return k;

    unsigned char tag[32];
    std::string secret = W2A(kSecret);
    if (!HmacSha256(secret.data(), (DWORD)secret.size(), b, 9, tag)) return k;
    for (int i = 0; i < 7; ++i) if (tag[i] != b[9 + i]) return k;

    k.valid = true;
    k.id = (uint32_t)b[1] | ((uint32_t)b[2] << 8) | ((uint32_t)b[3] << 16) | ((uint32_t)b[4] << 24);
    k.expiryDay = (int)b[7] | ((int)b[8] << 8);

    time_t now = time(nullptr);
    int today = (int)((now - 1577836800LL) / 86400);
    if (k.expiryDay != 0xFFFF && k.expiryDay < today) k.expired = true;
    return k;
}

static std::wstring DayText(int day) {
    time_t t = 1577836800LL + (time_t)day * 86400;
    struct tm tmv{};
    gmtime_s(&tmv, &t);
    return fmt(L"%04d-%02d-%02d", tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday);
}

static bool IsRevoked(uint32_t id, const std::string& list) {
    char needle[16];
    sprintf(needle, "%08X", id);
    std::string cur;
    for (size_t i = 0; i <= list.size(); ++i) {
        char c = i < list.size() ? list[i] : '\n';
        if (c == '\r') continue;
        if (c == '\n') {
            std::string t = cur;
            cur.clear();
            size_t a = t.find_first_not_of(" \t");
            if (a == std::string::npos) continue;
            t = t.substr(a, t.find_last_not_of(" \t") - a + 1);
            if (t.empty() || t[0] == '#') continue;
            if (_stricmp(t.c_str(), needle) == 0) return true;
        } else {
            cur += c;
        }
    }
    return false;
}

static bool ResourceData(int id, const void** data, DWORD* size) {
    HRSRC r = FindResourceW(g_inst, MAKEINTRESOURCEW(id), (LPCWSTR)RT_RCDATA);
    if (!r) return false;
    HGLOBAL g = LoadResource(g_inst, r);
    if (!g) return false;
    *data = LockResource(g);
    *size = SizeofResource(g_inst, r);
    return *data != nullptr && *size > 0;
}

static void PlayRes(int id) {
    const void* d = nullptr; DWORD n = 0;
    if (ResourceData(id, &d, &n))
        PlaySoundW((LPCWSTR)d, nullptr, SND_MEMORY | SND_ASYNC | SND_NODEFAULT);
}

/* ---------------------------------------------------------- processes ---- */

static DWORD FindPid(const wchar_t* exe) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exe) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static bool ProcessStartTime(DWORD pid, FILETIME* out) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;
    FILETIME c{}, e{}, k{}, u{};
    bool ok = GetProcessTimes(h, &c, &e, &k, &u) != 0;
    CloseHandle(h);
    if (ok && out) *out = c;
    return ok;
}

struct WinFind { DWORD pid; HWND hwnd; };

static BOOL CALLBACK EnumFindMain(HWND w, LPARAM lp) {
    auto* f = (WinFind*)lp;
    DWORD pid = 0;
    GetWindowThreadProcessId(w, &pid);
    if (pid != f->pid || !IsWindowVisible(w) || GetWindow(w, GW_OWNER) != nullptr) return TRUE;
    RECT r{};
    GetWindowRect(w, &r);
    if (r.right - r.left < 80 || r.bottom - r.top < 80) return TRUE;
    f->hwnd = w;
    return FALSE;
}

static HWND FindMainWindow(DWORD pid) {
    WinFind f{ pid, nullptr };
    EnumWindows(EnumFindMain, (LPARAM)&f);
    return f.hwnd;
}

static bool FocusGame(DWORD pid) {
    for (int i = 0; i < 25; ++i) {
        HWND w = FindMainWindow(pid);
        if (w) {
            if (IsIconic(w)) ShowWindow(w, SW_RESTORE);
            DWORD fg = GetWindowThreadProcessId(GetForegroundWindow(), nullptr);
            DWORD self = GetCurrentThreadId();
            AttachThreadInput(self, fg, TRUE);
            SetForegroundWindow(w);
            BringWindowToTop(w);
            SetActiveWindow(w);
            AttachThreadInput(self, fg, FALSE);
            return true;
        }
        Sleep(300);
    }
    return false;
}

static void TerminateGame() {
    DWORD pid = FindPid(kGames);
    if (!pid) return;
    HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (h) { TerminateProcess(h, 1); CloseHandle(h); }
}

/* start a process with stdout+stderr redirected to a file */
static bool SpawnCapture(const std::wstring& exe, const std::wstring& args,
                         const std::wstring& cwd, const std::wstring& logPath,
                         PROCESS_INFORMATION* pi, bool hidden) {
    SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };
    HANDLE hOut = CreateFileW(logPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hOut == INVALID_HANDLE_VALUE) return false;
    HANDLE hNul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              &sa, OPEN_EXISTING, 0, nullptr);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = hidden ? SW_HIDE : SW_SHOWNORMAL;
    si.hStdOutput = hOut;
    si.hStdError = hOut;
    si.hStdInput = hNul;

    std::wstring cmd = L"\"" + exe + L"\" " + args;
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    BOOL ok = CreateProcessW(exe.c_str(), buf.data(), nullptr, nullptr, TRUE,
                             CREATE_NO_WINDOW, nullptr, cwd.c_str(), &si, pi);
    CloseHandle(hOut);
    if (hNul != INVALID_HANDLE_VALUE) CloseHandle(hNul);
    return ok != 0;
}

static bool RunAndWait(const std::wstring& exe, const std::wstring& args,
                       const std::wstring& cwd, const std::wstring& logPath,
                       DWORD timeoutMs, const char* successMarker, bool* matched) {
    PROCESS_INFORMATION pi{};
    if (!SpawnCapture(exe, args, cwd, logPath, &pi, true)) return false;
    DWORD waited = 0;
    bool ok = false;
    if (matched) *matched = false;
    while (waited < timeoutMs) {
        DWORD w = WaitForSingleObject(pi.hProcess, 300);
        std::string txt = ReadTail(logPath, 8192);
        if (successMarker && txt.find(successMarker) != std::string::npos) {
            ok = true;
            if (matched) *matched = true;
            break;
        }
        if (w == WAIT_OBJECT_0) { ok = true; break; }
        waited += 300;
    }
    if (WaitForSingleObject(pi.hProcess, 0) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 2000);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (!ok && successMarker) {
        std::string txt = ReadTail(logPath, 8192);
        if (txt.find(successMarker) != std::string::npos) {
            ok = true;
            if (matched) *matched = true;
        }
    }
    return ok;
}

/* ------------------------------------------------------- injection ------- */

struct InjectOutcome {
    bool ok = false;
    std::wstring title;
    std::wstring detail;
    bool menuAlready = false;
};

/* The component set is staged in the customer's own profile, next to the key
 * file, so nothing ever appears in the folder the loader was downloaded to. */
static std::wstring MakeStageDir() {
    wchar_t rnd[16];
    swprintf_s(rnd, L"%04X%04X", GetCurrentProcessId() & 0xFFFF, (unsigned)(GetTickCount() & 0xFFFF));
    std::wstring name = std::wstring(L"sp-") + rnd;

    std::wstring app = AppDataDir() + L"\\" + name;
    if (CreateDirectoryW(app.c_str(), nullptr)) return app;

    wchar_t self[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, self, MAX_PATH)) {
        std::wstring s(self);
        size_t slash = s.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            std::wstring d = s.substr(0, slash) + L"\\" + name;
            if (CreateDirectoryW(d.c_str(), nullptr)) return d;
        }
    }

    wchar_t tmp[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmp)) return L"";
    std::wstring dir = std::wstring(tmp) + name;
    if (!CreateDirectoryW(dir.c_str(), nullptr)) return L"";
    return dir;
}

static bool ExtractRes(int id, const std::wstring& dir, const wchar_t* name, std::wstring* outPath) {
    const void* data = nullptr;
    DWORD size = 0;
    if (!ResourceData(id, &data, &size)) return false;
    std::wstring p = dir + L"\\" + name;
    if (!WriteFileAll(p, data, size)) return false;
    if (outPath) *outPath = p;
    return true;
}

static void CleanupTemp() {
    if (g_tempDir.empty()) return;
    WIN32_FIND_DATAW fd{};
    HANDLE f = FindFirstFileW((g_tempDir + L"\\*").c_str(), &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                std::wstring p = g_tempDir + L"\\" + fd.cFileName;
                SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_NORMAL);
                if (!DeleteFileW(p.c_str())) {
                    /* The client stays locked by the game for the whole
                     * session; Windows can remove it on the next boot. */
                    MoveFileExW(p.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
                }
            }
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    SetFileAttributesW(g_tempDir.c_str(), FILE_ATTRIBUTE_NORMAL);
    RemoveDirectoryW(g_tempDir.c_str());
    g_tempDir.clear();
}

static void SetStatus(HWND hwnd, const std::wstring& head, const std::wstring& detail) {
    PostUi(hwnd, WM_APP_PROGRESS, head, detail);
}

/* ------------------------------------------------------- injection ------- */

/* The CS2 client is an ordinary 64-bit DLL with a DllMain entry point, so a
 * plain LoadLibraryW remote thread is enough. Everything stays inside the
 * game's own address space: no file is dropped into the Steam folder, no
 * driver is mapped and no second tool has to run, which also means the one
 * window the customer sees is this loader. */

static bool EnableDebugPrivilege() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return false;
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr) != 0 &&
             GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok;
}

/* True only when *our* file is already mapped into the target. Matching the
 * bare file name is not enough: Counter-Strike 2 ships its own client.dll, so a
 * name check reports success without anything having been loaded. */
static bool ModuleInProcess(DWORD pid, const std::wstring& path) {
    std::wstring want = path;
    for (auto& c : want) c = (wchar_t)towlower(c);
    size_t slash = want.find_last_of(L"\\/");
    std::wstring wantName = (slash == std::wstring::npos) ? want : want.substr(slash + 1);

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return false;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    bool found = false;
    if (Module32FirstW(snap, &me)) {
        do {
            std::wstring have = me.szExePath;
            for (auto& c : have) c = (wchar_t)towlower(c);
            if (have.empty()) {
                std::wstring name = me.szModule;
                for (auto& c : name) c = (wchar_t)towlower(c);
                if (name == wantName) { found = true; break; }
                continue;
            }
            if (have == want) { found = true; break; }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

static bool InjectDll(DWORD pid, const std::wstring& dll, std::wstring* why) {
    if (ModuleInProcess(pid, dll)) return true;

    HANDLE hp = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                            FALSE, pid);
    if (!hp) {
        if (why) *why = fmt(L"the game refused access (error %lu)", GetLastError());
        return false;
    }

    bool ok = false;
    DWORD lastWait = 0, lastCode = 0;
    const SIZE_T bytes = (dll.size() + 1) * sizeof(wchar_t);
    void* remote = VirtualAllocEx(hp, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        if (why) *why = fmt(L"could not allocate memory in the game (error %lu)", GetLastError());
    } else if (!WriteProcessMemory(hp, remote, dll.c_str(), bytes, nullptr)) {
        if (why) *why = fmt(L"could not write into the game (error %lu)", GetLastError());
    } else {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        auto loadLib = (LPTHREAD_START_ROUTINE)GetProcAddress(k32, "LoadLibraryW");
        HANDLE th = CreateRemoteThread(hp, nullptr, 0, loadLib, remote, 0, nullptr);
        if (!th) {
            if (why) *why = fmt(L"could not start the loader thread (error %lu)", GetLastError());
        } else {
            DWORD wait = WaitForSingleObject(th, 30000);
            DWORD code = 0;
            GetExitCodeThread(th, &code);
            lastWait = wait; lastCode = code;
            ok = (wait == WAIT_OBJECT_0) && code != 0;
            if (!ok && why) {
                *why = (wait != WAIT_OBJECT_0)
                           ? L"the game did not answer in time"
                           : fmt(L"the client did not load (code %lu)", code);
            }
            CloseHandle(th);
        }
        VirtualFreeEx(hp, remote, 0, MEM_RELEASE);
    }
    CloseHandle(hp);

    (void)lastWait; (void)lastCode;
    return ok;
}

/* Second route, same goal: some titles block `CreateRemoteThread` with a
 * user-mode hook while the native service underneath is untouched, so the
 * thread is created through ntdll instead. Every step is checked and nothing is
 * assumed about the result, exactly like the first route. */
typedef LONG(NTAPI* pfnNtCreateThreadEx)(PHANDLE, ACCESS_MASK, LPVOID, HANDLE,
                                         LPTHREAD_START_ROUTINE, LPVOID, ULONG,
                                         SIZE_T, SIZE_T, SIZE_T, LPVOID);

static bool InjectDllNative(DWORD pid, const std::wstring& dll, std::wstring* why) {
    if (ModuleInProcess(pid, dll)) return true;

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pfnNtCreateThreadEx create =
        nt ? (pfnNtCreateThreadEx)GetProcAddress(nt, "NtCreateThreadEx") : nullptr;
    if (!create) {
        if (why) *why = L"the native thread service is unavailable";
        return false;
    }

    HANDLE hp = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                            FALSE, pid);
    if (!hp) {
        if (why) *why = fmt(L"the game refused access (error %lu)", GetLastError());
        return false;
    }

    bool ok = false;
    DWORD lastWait = 0, lastCode = 0;
    const SIZE_T bytes = (dll.size() + 1) * sizeof(wchar_t);
    void* remote = VirtualAllocEx(hp, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        if (why) *why = fmt(L"could not allocate memory in the game (error %lu)", GetLastError());
    } else if (!WriteProcessMemory(hp, remote, dll.c_str(), bytes, nullptr)) {
        if (why) *why = fmt(L"could not write into the game (error %lu)", GetLastError());
    } else {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        auto loadLib = (LPTHREAD_START_ROUTINE)GetProcAddress(k32, "LoadLibraryW");
        HANDLE th = nullptr;
        LONG st = create(&th, THREAD_ALL_ACCESS, nullptr, hp, loadLib, remote, 0, 0, 0, 0, nullptr);
        if (st < 0 || !th) {
            if (why) *why = fmt(L"the game refused the loader thread (0x%08X)", (unsigned)st);
        } else {
            DWORD wait = WaitForSingleObject(th, 30000);
            DWORD code = 0;
            GetExitCodeThread(th, &code);
            lastWait = wait; lastCode = code;
            ok = (wait == WAIT_OBJECT_0) && code != 0;
            if (!ok && why) {
                *why = (wait != WAIT_OBJECT_0)
                           ? L"the game did not answer in time"
                           : fmt(L"the client did not load (code %lu)", code);
            }
            CloseHandle(th);
        }
        VirtualFreeEx(hp, remote, 0, MEM_RELEASE);
    }
    CloseHandle(hp);

    (void)lastWait; (void)lastCode;
    return ok;
}

/* Loads the client into the game through every route we have. Returns true as
 * soon as one of them lands, and reports the last reason otherwise. */
static bool InjectClient(DWORD pid, const std::wstring& dll, std::wstring* why) {
    std::wstring first;
    if (InjectDll(pid, dll, &first)) return true;
    if (ModuleInProcess(pid, dll)) return true;

    std::wstring second;
    if (InjectDllNative(pid, dll, &second)) return true;

    if (why) *why = second.empty() ? first : (first + L"; " + second);
    return false;
}

/* A crashed run used to leave the staged client behind; every start sweeps the
 * folders a previous run could not delete. */
static void SweepStageDirs() {
    std::wstring base = AppDataDir();
    WIN32_FIND_DATAW fd{};
    HANDLE f = FindFirstFileW((base + L"\\sp-*").c_str(), &fd);
    if (f == INVALID_HANDLE_VALUE) return;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        std::wstring dir = base + L"\\" + fd.cFileName;
        WIN32_FIND_DATAW ff{};
        HANDLE g = FindFirstFileW((dir + L"\\*").c_str(), &ff);
        if (g != INVALID_HANDLE_VALUE) {
            do {
                if (!(ff.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
                    DeleteFileW((dir + L"\\" + ff.cFileName).c_str());
            } while (FindNextFileW(g, &ff));
            FindClose(g);
        }
        RemoveDirectoryW(dir.c_str());
    } while (FindNextFileW(f, &fd));
    FindClose(f);
}

/* -------------------------------------------------------- trusted mode ---
 * Counter-Strike 2 maps a third-party image only when it was started with
 * `-allow_third_party_software`. In Trusted Mode the load still hands back a
 * handle, so the failure is silent and the client simply never appears - the
 * game's own command line is the only reliable signal. Nothing here fakes or
 * bypasses that switch: the loader reads it and either acts on it or tells the
 * customer exactly what to change. */
static std::wstring RemoteCommandLine(DWORD pid) {
    typedef LONG(NTAPI* pfnNtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pfnNtQueryInformationProcess query =
        nt ? (pfnNtQueryInformationProcess)GetProcAddress(nt, "NtQueryInformationProcess") : nullptr;
    if (!query) return L"";

    HANDLE hp = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hp) return L"";

    struct BasicInfo {
        PVOID reserved1;      /* NTSTATUS + padding */
        PVOID peb;
        PVOID reserved2[2];   /* AffinityMask, BasePriority + padding */
        ULONG_PTR pid;
        PVOID reserved3;
    };
    BasicInfo bi{};
    ULONG got = 0;
    std::wstring out;
    if (query(hp, 0 /*ProcessBasicInformation*/, &bi, sizeof(bi), &got) == 0 && bi.peb) {
        void* params = nullptr;
        if (ReadProcessMemory(hp, (BYTE*)bi.peb + 0x20, &params, sizeof(params), nullptr) && params) {
            struct UString { USHORT len; USHORT max; PVOID buf; };
            UString cmd{};
            if (ReadProcessMemory(hp, (BYTE*)params + 0x70, &cmd, sizeof(cmd), nullptr) &&
                cmd.buf && cmd.len > 0 && cmd.len < 32768) {
                std::wstring s((size_t)cmd.len / sizeof(wchar_t), L'\0');
                if (ReadProcessMemory(hp, cmd.buf, &s[0], cmd.len, nullptr)) out = s;
            }
        }
    }
    CloseHandle(hp);
    return out;
}

static bool ThirdPartyAllowed(DWORD pid) {
    std::wstring line = RemoteCommandLine(pid);
    if (line.empty()) return true;           /* cannot read it: do not block the customer */
    std::wstring low = line;
    for (auto& c : low) c = (wchar_t)towlower(c);
    return low.find(L"-allow_third_party_software") != std::wstring::npos;
}

/* Starts the game through Steam with the option already in place, so the very
 * first launch on a fresh machine works without the customer editing anything. */
static void LaunchGameWithFlag() {
    wchar_t steamExe[MAX_PATH]{};
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", 0, KEY_QUERY_VALUE, &key) == ERROR_SUCCESS) {
        DWORD cb = sizeof(steamExe) - sizeof(wchar_t), type = 0;
        RegQueryValueExW(key, L"SteamExe", nullptr, &type, (LPBYTE)steamExe, &cb);
        RegCloseKey(key);
    }
    if (steamExe[0]) {
        ShellExecuteW(nullptr, L"open", steamExe,
                      L"-applaunch 730 -allow_third_party_software", nullptr, SW_SHOWNORMAL);
    } else {
        ShellExecuteW(nullptr, L"open", kSteamUrl, nullptr, nullptr, SW_SHOWNORMAL);
    }
}

/* The client keeps its own diagnostics next to the profile (%LOCALAPPDATA%\Zeynx),
 * so a startup failure that the game swallows can still be seen from here. */
static std::wstring ClientCrashLog() {
    std::wstring base = AppDataDir();
    size_t slash = base.find_last_of(L'\\');
    if (slash != std::wstring::npos) base = base.substr(0, slash);
    return base + L"\\Zeynx\\zeynx_crash.log";
}

static FILETIME FileStamp(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA d{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &d)) return FILETIME{};
    return d.ftLastWriteTime;
}

static bool StampAfter(const FILETIME& a, const FILETIME& b) {
    return CompareFileTime(&a, &b) > 0;
}

static DWORD ProcessAgeSeconds(DWORD pid) {
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return 0;
    FILETIME created{}, exited{}, kernel{}, user{};
    DWORD age = 0;
    if (GetProcessTimes(hp, &created, &exited, &kernel, &user)) {
        ULARGE_INTEGER c{}; c.LowPart = created.dwLowDateTime; c.HighPart = created.dwHighDateTime;
        FILETIME now{};
        GetSystemTimeAsFileTime(&now);
        ULARGE_INTEGER n{}; n.LowPart = now.dwLowDateTime; n.HighPart = now.dwHighDateTime;
        if (n.QuadPart > c.QuadPart) age = (DWORD)((n.QuadPart - c.QuadPart) / 10000000ULL);
    }
    CloseHandle(hp);
    return age;
}

static DWORD WINAPI InjectThread(LPVOID param) {
    HWND hwnd = (HWND)param;
    InjectOutcome r;

    EnableDebugPrivilege();

    /* 1. the game ------------------------------------------------------- */
    DWORD pid = FindPid(kGames);
    bool launched = false;
    if (!pid) {
        launched = true;
        SetStatus(hwnd, L"Opening Counter-Strike 2",
                  L"Steam is starting the game with third-party software allowed. Wait for the main menu.");
        LaunchGameWithFlag();
    } else if (!ThirdPartyAllowed(pid)) {
        r.title = L"Counter-Strike 2 is in Trusted Mode";
        r.detail = L"Trusted Mode blocks the client and the game cannot report it, so it has to be "
                   L"turned off once: Steam -> Library -> right-click Counter-Strike 2 -> Properties -> "
                   L"Launch Options, add  -allow_third_party_software  then close the game, start it "
                   L"again and press Login & Inject. The loader starts the game with this option by "
                   L"itself whenever it is the one opening it.";
        PostUi(hwnd, WM_APP_ERROR, r.title, r.detail);
        return 0;
    }

    SetStatus(hwnd, L"Counter-Strike 2 is open",
              L"Waiting for the game window, then the client goes in.");
    for (int i = 0; i < (launched ? 900 : 150); ++i) {   /* 6 min when we started it */
        pid = FindPid(kGames);
        if (!pid) break;
        if (FindMainWindow(pid)) break;
        if (i > 0 && i % 100 == 0) {
            SetStatus(hwnd, L"Waiting for Counter-Strike 2",
                      L"Steam is opening the game. Stay in the main menu once it appears.");
        }
        Sleep(400);
    }
    if (!pid) {
        r.title = launched ? L"Counter-Strike 2 did not start" : L"Counter-Strike 2 closed";
        r.detail = launched
            ? L"Steam did not open the game, or it was closed before it finished loading. Start Counter-Strike 2 from Steam and press Login & Inject again."
            : L"The game exited before the client could load. Start it again and press Login & Inject.";
        PostUi(hwnd, WM_APP_ERROR, r.title, r.detail);
        return 0;
    }

    /* 2. stage the client ---------------------------------------------- */
    SetStatus(hwnd, L"Preparing the client", L"Unpacking everything into a private folder.");
    g_tempDir = MakeStageDir();
    if (g_tempDir.empty()) {
        r.title = L"Could not create a working folder";
        r.detail = L"Windows refused access to the profile folder. Run the loader again as administrator.";
        PostUi(hwnd, WM_APP_ERROR, r.title, r.detail);
        return 0;
    }

    std::wstring dll, inj;
    /* The client keeps the name it was built with, so anything it resolves
     * relative to its own file still works. */
    if (!ExtractRes(IDR_DLL, g_tempDir, L"zeynx.dll", &dll)) {
        r.title = L"The client is damaged";
        r.detail = L"Windows blocked the client file. Add the loader folder to your antivirus exclusions and try again.";
        CleanupTemp();
        PostUi(hwnd, WM_APP_ERROR, r.title, r.detail);
        return 0;
    }

    /* 3. the client hooks renderer structures that only exist once the game has
     *    finished loading, and it fails its own start-up if it goes in too
     *    early, so the process has to be at least this old before the first
     *    attempt. The wait is bounded: if the age cannot be read at all the
     *    loader simply gives the game a fixed grace period instead of spinning. */
    const DWORD kMinAge = 60;
    const DWORD kMaxWait = 180;
    bool ageKnown = ProcessAgeSeconds(pid) > 0;
    DWORD waited = 0;
    for (;;) {
        DWORD current = FindPid(kGames);
        if (!current) break;
        pid = current;
        if (ageKnown) {
            DWORD age = ProcessAgeSeconds(pid);
            if (age >= kMinAge) break;
            SetStatus(hwnd, L"Letting the game finish loading",
                      fmt(L"Going in in %d seconds. Stay in the main menu.",
                          (int)(kMinAge - age)));
        } else {
            if (waited >= 40) break;
            SetStatus(hwnd, L"Letting the game finish loading",
                      fmt(L"Going in in %d seconds. Stay in the main menu.",
                          (int)(40 - waited)));
        }
        if (waited >= kMaxWait) break;
        Sleep(1000);
        ++waited;
    }
    if (!FindPid(kGames)) {
        r.title = L"Counter-Strike 2 closed";
        r.detail = L"The game exited before the client could load. Start it again and press Login & Inject.";
        PostUi(hwnd, WM_APP_ERROR, r.title, r.detail);
        CleanupTemp();
        return 0;
    }

    /* 4. inject ---------------------------------------------------------
     *    One attempt only: the loader thread returns as soon as the image is
     *    mapped, while the client initialises on its own thread, so a second
     *    attempt would map a second copy on top of the first. */
    SetStatus(hwnd, L"Injecting the client", L"Loading the menu into the game.");
    std::wstring lastWhy;
    std::wstring crashLog = ClientCrashLog();
    FILETIME crashBefore = FileStamp(crashLog);

    bool injected = InjectClient(pid, dll, &lastWhy);

    if (injected) {
        /* The client reports its own start-up. A crash inside the game is
         * swallowed by Windows, so its diagnostics file is the only honest
         * signal - never claim success on the strength of the map alone. */
        SetStatus(hwnd, L"Client loaded", L"Waiting for the menu to come up.");
        bool crashed = false;
        for (int i = 0; i < 12 && !crashed; ++i) {
            Sleep(1000);
            if (!FindPid(kGames)) { crashed = true; break; }
            if (StampAfter(FileStamp(crashLog), crashBefore)) crashed = true;
        }
        if (!crashed) {
            r.ok = true;
            SetStatus(hwnd, L"Client loaded",
                      L"Press INSERT inside Counter-Strike 2 to open the menu.");
            PostUi(hwnd, WM_APP_VERIFIED, L"", L"");
            CleanupTemp();
            return 1;
        }

        r.title = L"The menu did not come up";
        r.detail = L"The client shut itself down while starting. Restart Counter-Strike 2, wait for "
                   L"the main menu and press Login & Inject again.";
        ReportInjectionFailure(g_key, "Client crashed during initialisation (its own diagnostics log).");
        PostUi(hwnd, WM_APP_ERROR, r.title, r.detail);
        CleanupTemp();
        return 0;
    }

    /* 5. fallback: the vendor injector, same client, its own panel ------- */
    if (!ExtractRes(IDR_INJECTOR, g_tempDir, L"injector.exe", &inj)) {
        r.title = L"Injection failed";
        r.detail = L"The direct route did not answer (" + lastWhy +
                   L") and the fallback injector is missing. Reinstall the loader.";
        ReportInjectionFailure(g_key, "LoadLibrary injection failed and no fallback injector: " + W2A(lastWhy));
        PostUi(hwnd, WM_APP_ERROR, r.title, r.detail);
        CleanupTemp();
        return 0;
    }

    SetStatus(hwnd, L"Starting the injector",
              L"The direct route did not answer, opening the injector panel instead.");
    {
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        std::wstring cmd = L"\"" + inj + L"\"";
        std::vector<wchar_t> b(cmd.begin(), cmd.end());
        b.push_back(0);
        if (CreateProcessW(inj.c_str(), b.data(), nullptr, nullptr, FALSE, 0,
                           nullptr, g_tempDir.c_str(), &si, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            r.ok = true;
            SetStatus(hwnd, L"Press Launch in the injector",
                      L"The direct route did not answer (" + lastWhy +
                      L"). Use Launch in the panel that just opened, then INSERT in game.");
            PostUi(hwnd, WM_APP_VERIFIED, L"", L"");
            return 1;
        }
    }

    r.title = L"Injection failed";
    r.detail = L"The client could not be loaded (" + lastWhy +
               L"). Restart the game, wait for the main menu and try again.";
    ReportInjectionFailure(g_key, "LoadLibrary injection failed and the fallback injector did not start: " + W2A(lastWhy));
    PostUi(hwnd, WM_APP_ERROR, r.title, r.detail);
    CleanupTemp();
    return 0;
}

/* ------------------------------------------------------------- threads --- */

/* -------------------------------------------------------------- heartbeat --
 * The heartbeat runs as a detached, hidden PowerShell script that re-checks the
 * key every five minutes and closes the game when the server revokes it, so the
 * loader itself never has to stay resident with the client in its own memory. */

static const char* kHeartbeatScript = R"PS(param([string]$Hwid = '')

$ErrorActionPreference = 'SilentlyContinue'
$url     = 'https://schwapriv.cc/api/heartbeat'
$product = 'cs2-internal'
$version = '1.0.1'
$keyFile = ($product -replace '[-_ ]','') + '_license_key'
$keyPath = Join-Path $env:LOCALAPPDATA ('SchwaPriv\' + $keyFile)
$logPath = Join-Path $env:LOCALAPPDATA 'SchwaPriv\heartbeat.log'

function Write-Log([string]$m) {
    try {
        $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m
        Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
    } catch { }
}

function Show-Box([string]$title, [string]$text) {
    try {
        $w = New-Object -ComObject WScript.Shell
        $w.Popup($text, 25, $title, 48) | Out-Null
    } catch { }
}

function Stop-Game {
    try {
        Get-Process -Name 'cs2' -ErrorAction SilentlyContinue | Stop-Process -Force
    } catch { }
}

$nl = [Environment]::NewLine

if (-not $Hwid) {
    try {
        $g = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid
    } catch {
        $g = "$env:COMPUTERNAME-$env:USERNAME"
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $Hwid = -join ($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($g)) | ForEach-Object { $_.ToString('x2') })
}

$deadline = (Get-Date).AddHours(12)
$seenGame = $false
$misses = 0

while ((Get-Date) -lt $deadline) {
    if (-not (Test-Path -LiteralPath $keyPath)) { break }
    $key = ([System.IO.File]::ReadAllText($keyPath)).Trim()
    if (-not $key) { break }

    $game = Get-Process -Name 'cs2' -ErrorAction SilentlyContinue
    if ($game) {
        $seenGame = $true
        $misses = 0
    } elseif ($seenGame) {
        $misses++
        if ($misses -ge 3) { break }
    } else {
        $misses++
        if ($misses -ge 4) { break }
    }

    $body = @{
        key      = $key
        hwid     = $Hwid
        product  = $product
        version  = $version
        label    = $env:COMPUTERNAME
        platform = 'win32'
    } | ConvertTo-Json -Compress

    $denied = $false
    $reason = ''
    try {
        Invoke-RestMethod -Uri $url -Method Post -ContentType 'application/json; charset=utf-8' -Body ([System.Text.Encoding]::UTF8.GetBytes($body)) -TimeoutSec 8 -UseBasicParsing | Out-Null
    } catch {
        $status = $null
        if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
        if ($status -eq 403) {
            $denied = $true
            try {
                $sr = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
                $txt = $sr.ReadToEnd()
                $sr.Dispose()
                $obj = $txt | ConvertFrom-Json
                if ($obj.reason) { $reason = [string]$obj.reason }
            } catch { }
        } else {
            Write-Log ('network error: ' + $_.Exception.Message)
        }
    }

    if ($denied) {
        Write-Log ('denied: ' + $reason)
        if ($reason -eq 'product_updating') {
            Show-Box 'SchwaPriv - Bakim / Maintenance' ('URUN GECICI OLARAK BAKIMDA. Girisler kapatildi ve tum anahtarlar duraklatildi; kalan sure donduruldu. Oyunu ve araci kapatin, guncelleme bitince tekrar giris yapin.' + $nl + $nl + 'The product is being updated. Entries are disabled and every key is paused; your remaining time is frozen. Close the game and the tool, then sign in again once the update is finished.')
        } elseif ($reason -eq 'product_detected') {
            Show-Box 'SchwaPriv - Tespit / Detected' ('URUN SU ANDA TESPIT EDILDI. Ban riskinden kacinmak icin oyun ve arac kapatiliyor.' + $nl + $nl + 'The product is currently detected. Closing the game and the tool to avoid a ban.')
        } elseif ($reason -eq 'license_expired') {
            Show-Box 'SchwaPriv' ('Lisans suresi doldu. Discord uzerinden yeni anahtar alin.' + $nl + $nl + 'Your licence has expired. Ask for a new key on Discord.')
        } elseif ($reason -eq 'license_revoked' -or $reason -eq 'license_suspended') {
            Show-Box 'SchwaPriv' ('Lisans artik gecerli degil (' + $reason + ').' + $nl + $nl + 'This licence is no longer valid.')
        } else {
            Show-Box 'SchwaPriv' ('Lisans dogrulanamadi (' + $reason + ').' + $nl + $nl + 'The licence could not be validated.')
        }
        Stop-Game
        break
    }

    Start-Sleep -Seconds 300
}

exit 0
)PS";

static bool WriteHeartbeatScript() {
    std::wstring path = AppDataDir() + L"\\heartbeat.ps1";
    std::string s(kHeartbeatScript);
    return WriteFileAll(path, s.data(), (DWORD)s.size());
}

static void StartHeartbeatScript() {
    if (g_hbStarted) return;
    g_hbStarted = true;
    if (!WriteHeartbeatScript()) return;

    std::wstring script = AppDataDir() + L"\\heartbeat.ps1";
    std::wstring hwid = A2W(MachineHwid());
    std::wstring cmd = L"powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"" +
                       script + L"\" -Hwid \"" + hwid + L"\"";

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> b(cmd.begin(), cmd.end());
    b.push_back(0);
    if (CreateProcessW(nullptr, b.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                       nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

struct VerifyCtx { HWND hwnd; std::wstring key; };

/* Bilingual (Turkish first, English second) copy for the product-wide freeze.
 * Applied both to a fresh login attempt and to a heartbeat refusal, so a
 * maintenance window mid-session is explained instead of a bare error code. */
static bool FillGateMessage(const std::wstring& reason, std::wstring& head, std::wstring& detail) {
    if (reason == L"product_updating") {
        head = L"\u26a0\ufe0f \u00dcr\u00fcn Ge\u00e7ici Olarak Bak\u0131mda (Updating)";
        detail =
            L"\u00dcr\u00fcn \u015fu anda bir g\u00fcvenlik/stabilite g\u00fcncellemesinden ge\u00e7iyor ve "
            L"tekrar Undetected yap\u0131lmaya \u00e7al\u0131\u015f\u0131l\u0131yor. Giri\u015fler ge\u00e7ici "
            L"olarak kapat\u0131ld\u0131 ve t\u00fcm lisans anahtarlar\u0131 duraklat\u0131ld\u0131; kalan "
            L"s\u00fcreniz donduruldu ve \u00fcr\u00fcn Undetected oldu\u011funda kald\u0131\u011f\u0131 yerden "
            L"devam edecek. G\u00fcncelleme bitince l\u00fctfen tekrar giri\u015f yap\u0131n. Tahmini s\u00fcre "
            L"i\u00e7in Discord ve web sitemizi takip edin.\n\n"
            L"The product is receiving a security/stability update and is being made Undetected again. "
            L"Entries are temporarily disabled and all licence keys are paused; your remaining time is frozen "
            L"and will resume automatically once the product is Undetected. Please sign in again when the "
            L"update is finished. Follow Discord and our website for the ETA.";
        return true;
    }
    if (reason == L"product_detected") {
        head = L"\U0001F6A8 \u00dcr\u00fcn \u015eu Anda Tespit Edildi (Detected)";
        detail =
            L"G\u00fcvenli\u011finiz i\u00e7in giri\u015fler devre d\u0131\u015f\u0131 b\u0131rak\u0131ld\u0131 "
            L"ve t\u00fcm aktif anahtarlar otomatik olarak duraklat\u0131ld\u0131. L\u00fctfen giri\u015f "
            L"yapmay\u0131 denemeyin; ban riskinden ka\u00e7\u0131nmak i\u00e7in oyunu ve arac\u0131 kapat\u0131n. "
            L"Ekibimiz bypass \u00fczerinde \u00e7al\u0131\u015f\u0131yor. Geli\u015fmeler i\u00e7in Discord ve "
            L"web sitemizi takip edin.\n\n"
            L"For your safety entries are disabled and every active key has been paused automatically. "
            L"Do not try to log in; close the game and the tool to avoid a ban. Our team is working on a "
            L"bypass. Follow Discord and our website for updates.";
        return true;
    }
    return false;
}

static DWORD WINAPI VerifyThread(LPVOID param) {
    VerifyCtx* c = (VerifyCtx*)param;
    HWND hwnd = c->hwnd;
    std::wstring key = c->key;
    delete c;

    KeyInfo info = ParseKey(key);
    if (!info.valid) {
        PostUi(hwnd, WM_APP_ERROR, L"That key is not valid",
               L"Check that you copied all eight groups, e.g. SP-1A2B-3C4D-…");
        return 0;
    }

    std::string hwid = MachineHwid();
    std::string parts = HwidPartsJson();
    std::string body = "{\"key\":\"" + W2A(key) + "\",\"hwid\":\"" + hwid +
                       "\",\"product\":\"" + W2A(kProduct) + "\",\"version\":\"" + W2A(kVersion) +
                       "\",\"platform\":\"win32\"" + parts + IdentityJson() + "}";

    std::string out;
    int status = HttpPostJson(std::wstring(kBaseUrl) + L"/api/verify", body, out);

    if (status == 200) {
        PostUi(hwnd, WM_APP_VERIFIED, key, L"");
        return 0;
    }
    if (status == 403) {
        std::string reason = JsonStr(out, "reason");
        std::wstring r = A2W(reason);
        if (r == L"hwid_mismatch") {
            ReportHwidMismatchAsync(key);
            PostUi(hwnd, WM_APP_ERROR, L"Schwa is watching you!",
                   L"This licence key is locked to a different computer. A key can only be used on the machine that "
                   L"activated it first. This attempt has been logged in the control panel.");
        } else if (r == L"product_updating" || r == L"product_detected") {
            std::wstring head, detail;
            FillGateMessage(r, head, detail);
            PostUi(hwnd, WM_APP_ERROR, head, detail);
        } else if (r == L"license_expired") {
            /* Trust the server's date when it sent one; the key's own day field
             * is only a fallback for the offline path. */
            std::string serverExpiry = JsonStr(out, "expiresAt");
            std::wstring when;
            if (serverExpiry.size() >= 10) when = A2W(serverExpiry.substr(0, 10));
            else if (info.expiryDay != 0xFFFF) when = DayText(info.expiryDay);
            PostUi(hwnd, WM_APP_ERROR, L"EXPIRED",
                   when.empty()
                       ? fmt(L"Your licence has expired. Ask %s on Discord for a new key.", kDiscord)
                       : fmt(L"Your licence expired on %s. Ask %s on Discord for a new key.",
                             when.c_str(), kDiscord));
        } else if (r == L"license_revoked") {
            std::string note = JsonStr(out, "note");
            std::wstring detail = fmt(L"This key has been revoked. Contact %s if you need a new one.", kDiscord);
            if (!note.empty()) detail += L"\n\nnote: " + A2W(note);
            PostUi(hwnd, WM_APP_ERROR, L"Key revoked", detail);
        } else if (r == L"license_suspended") {
            std::string note = JsonStr(out, "note");
            std::wstring detail = fmt(L"This key is suspended. Contact %s on Discord.", kDiscord);
            if (!note.empty()) detail += L"\n\nnote: " + A2W(note);
            PostUi(hwnd, WM_APP_ERROR, L"Key suspended", detail);
        } else if (r == L"license_not_found") {
            std::string note = JsonStr(out, "note");
            std::wstring detail = L"This key does not exist in the licence database. Check it for typos.";
            if (!note.empty()) detail += L"\n\nnote: " + A2W(note);
            PostUi(hwnd, WM_APP_ERROR, L"Key not found", detail);
        } else if (r == L"device_blocked") {
            PostUi(hwnd, WM_APP_ERROR, L"Device blocked",
                   fmt(L"This computer has been blocked. Contact %s on Discord.", kDiscord));
        } else if (!reason.empty()) {
            PostUi(hwnd, WM_APP_ERROR, L"Access denied", A2W(reason));
        } else {
            PostUi(hwnd, WM_APP_ERROR, L"Access denied", L"The licence server refused this key.");
        }
        return 0;
    }
    if (status == 429) {
        PostUi(hwnd, WM_APP_ERROR, L"Too many attempts",
               L"Wait a minute and try again.");
        return 0;
    }
    if (status == 0 || status >= 500) {
        /* Offline: the signed key itself carries the expiry date. */
        if (info.expired) {
            PostUi(hwnd, WM_APP_ERROR, L"EXPIRED",
                   fmt(L"Your licence expired on %s. Ask %s on Discord for a new key.",
                       DayText(info.expiryDay).c_str(), kDiscord));
            return 0;
        }
        std::string revoked;
        const void* rdata = nullptr; DWORD rsize = 0;
        if (ResourceData(IDR_REVOKED, &rdata, &rsize)) revoked.assign((const char*)rdata, rsize);
        std::string local;
        if (ReadFileAll(AppDataDir() + L"\\revoked.txt", local)) revoked += "\n" + local;
        if (IsRevoked(info.id, revoked)) {
            PostUi(hwnd, WM_APP_ERROR, L"Key revoked",
                   fmt(L"This key has been revoked. Contact %s if you need a new one.", kDiscord));
            return 0;
        }
        /* The offline path trusts the locally signed key; refuse it under a
           debugger so a patched build cannot bypass the server that way. */
        if (g_debugger) {
            PostUi(hwnd, WM_APP_ERROR, L"Server verification required",
                   L"Could not reach the licence server. Turn off any VPN/proxy and try again.");
            return 0;
        }
        PostUi(hwnd, WM_APP_VERIFIED, key, L"offline");
        return 0;
    }

    PostUi(hwnd, WM_APP_ERROR, L"Licence server error",
           fmt(L"The server answered with HTTP %d. Try again in a minute.", status));
    return 0;
}

/* ------------------------------------------------------------- gdi+ ------ */

static void LoadLogo() {
    const void* data = nullptr;
    DWORD size = 0;
    if (!ResourceData(IDR_LOGO, &data, &size)) return;
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, size);
    if (!mem) return;
    void* p = GlobalLock(mem);
    memcpy(p, data, size);
    GlobalUnlock(mem);
    IStream* stream = nullptr;
    if (CreateStreamOnHGlobal(mem, TRUE, &stream) == S_OK) {
        g_logo = Bitmap::FromStream(stream);
        stream->Release();
    }
}

static void RoundPath(GraphicsPath& path, RectF r, float rad) {
    float d = rad * 2;
    if (d > r.Width) d = r.Width;
    if (d > r.Height) d = r.Height;
    path.AddArc(r.X, r.Y, d, d, 180, 90);
    path.AddArc(r.GetRight() - d, r.Y, d, d, 270, 90);
    path.AddArc(r.GetRight() - d, r.GetBottom() - d, d, d, 0, 90);
    path.AddArc(r.X, r.GetBottom() - d, d, d, 90, 90);
    path.CloseFigure();
}

static void FillRound(Graphics& g, RectF r, float rad, ARGB color) {
    GraphicsPath p;
    RoundPath(p, r, rad);
    SolidBrush b{Color(color)};
    g.FillPath(&b, &p);
}

static void StrokeRound(Graphics& g, RectF r, float rad, ARGB color, float width) {
    GraphicsPath p;
    RoundPath(p, r, rad);
    Pen pen{Color(color), (REAL)width};
    g.DrawPath(&pen, &p);
}

static void TextAt(Graphics& g, const std::wstring& s, RectF r, float px, ARGB color,
                   int style, StringAlignment ha, StringAlignment va, bool wrap) {
    FontFamily fam(L"Segoe UI");
    Gdiplus::Font f(&fam, px, style, UnitPixel);
    StringFormat sf;
    sf.SetAlignment(ha);
    sf.SetLineAlignment(va);
    if (!wrap) {
        sf.SetFormatFlags(StringFormatFlagsNoWrap);
        sf.SetTrimming(StringTrimmingEllipsisCharacter);
    }
    SolidBrush b{Color(color)};
    g.DrawString(s.c_str(), (INT)s.size(), &f, r, &sf, &b);
}

static void TextMono(Graphics& g, const std::wstring& s, RectF r, float px, ARGB color) {
    FontFamily fam(L"Consolas");
    Gdiplus::Font f(&fam, px, FontStyleRegular, UnitPixel);
    StringFormat sf;
    sf.SetFormatFlags(StringFormatFlagsNoWrap);
    SolidBrush b{Color(color)};
    g.DrawString(s.c_str(), (INT)s.size(), &f, r, &sf, &b);
}

/* ------------------------------------------------------------- layout ---- */

static RECT EditRect() {
    return RECT{ (LONG)(64 * g_scale), (LONG)(250 * g_scale),
                 (LONG)(516 * g_scale), (LONG)(290 * g_scale) };
}

static RECT PrimaryRect() {
    return RECT{ (LONG)(64 * g_scale), (LONG)(330 * g_scale),
                 (LONG)(516 * g_scale), (LONG)(380 * g_scale) };
}

static RECT SecondaryRect() {
    return RECT{ (LONG)(64 * g_scale), (LONG)(390 * g_scale),
                 (LONG)(516 * g_scale), (LONG)(428 * g_scale) };
}

static RECT CloseRect() {
    return RECT{ (LONG)(524 * g_scale), (LONG)(22 * g_scale),
                 (LONG)(556 * g_scale), (LONG)(54 * g_scale) };
}

static bool InRect(const RECT& r, POINT p) {
    return p.x >= r.left && p.x < r.right && p.y >= r.top && p.y < r.bottom;
}

/* --------------------------------------------------------------- paint --- */

/* --- intro animation helpers (float alpha + time based, no ImGui here) --- */

static float Clamp01(float v) { return v < 0.0f ? 0.0f : (v > 1.0f ? 1.0f : v); }
static float EaseOut(float v) { v = Clamp01(v); return 1.0f - (1.0f - v) * (1.0f - v); }
static float EaseInOut(float v) { v = Clamp01(v); return v * v * (3.0f - 2.0f * v); }

/* Multiplies the alpha channel of a colour, used for every faded element. */
static ARGB FadeColor(ARGB c, float a) {
    int A = (int)(((c >> 24) & 0xFF) * Clamp01(a));
    return (ARGB)(((ARGB)A << 24) | (c & 0x00FFFFFF));
}

static void DrawImageFade(Graphics& g, Image* img, const RectF& r, float a) {
    if (!img || a <= 0.001f) return;
    ImageAttributes ia;
    ColorMatrix cm = {
        1, 0, 0, 0, 0,
        0, 1, 0, 0, 0,
        0, 0, 1, 0, 0,
        0, 0, 0, Clamp01(a), 0,
        0, 0, 0, 0, 1 };
    ia.SetColorMatrix(&cm, ColorMatrixFlagsDefault, ColorAdjustTypeBitmap);
    g.DrawImage(img, r, 0, 0, img->GetWidth(), img->GetHeight(), UnitPixel, &ia);
}

/* Neon cyan spinner: dots around a circle, the newest one brightest, rotated
 * by time.  Built from plain GDI+ ellipse draws so it needs no assets. */
static void DrawSpinner(Graphics& g, float cx, float cy, float radius, float phase, float alpha) {
    const int N = 12;
    const float dot = 3.4f * g_scale;
    for (int i = 0; i < N; ++i) {
        float f = (float)i / (float)N;
        float ang = f * 6.2831853f + phase;
        float strength = 0.10f + 0.90f * f;      /* tail -> head */
        float x = cx + cosf(ang) * radius;
        float y = cy + sinf(ang) * radius;
        SolidBrush b{ Color((int)(255 * strength * Clamp01(alpha)), 127, 230, 247) };
        g.FillEllipse(&b, x - dot / 2.0f, y - dot / 2.0f, dot, dot);
    }
}

static IntroState IntroStateAt(double t) {
    if (t >= T_UI) return INTRO_UI;
    if (t >= T_LOGO) return INTRO_LOGO;
    if (t >= T_LOGGING) return INTRO_LOGGING;
    return INTRO_HELLO;
}

/* Draws the background-only intro.  The logo lands on the exact rect the main
 * card uses, so the switch to state 3 does not move it. */
static void DrawIntro(Graphics& g, int W, double t) {
    const float S = g_scale;
    const float cx = W / 2.0f;

    /* --- state 0: Hello, <user> --------------------------------------- */
    float helloA = EaseOut((float)(t / 0.70)) *
                   (1.0f - EaseInOut((float)((t - T_LOGGING) / 0.22)));

    /* --- state 1: Logging… + spinner ---------------------------------- */
    float loggingA = EaseOut((float)((t - T_LOGGING - 0.12) / 0.45)) *
                     (1.0f - EaseInOut((float)((t - T_LOGO) / 0.40)));

    /* --- state 2: logo fade + zoom ------------------------------------ */
    float logoA = EaseOut((float)((t - T_LOGO) / 0.80));

    if (helloA > 0.001f) {
        wchar_t user[128] = L"";
        if (!GetEnvironmentVariableW(L"USERNAME", user, 128) || !user[0]) wcscpy_s(user, L"player");
        std::wstring hello = L"Hello, " + std::wstring(user);

        /* soft halo behind the greeting */
        {
            RectF halo(cx - 220 * S, 280 * S, 440 * S, 120 * S);
            GraphicsPath hp;
            hp.AddEllipse(halo);
            PathGradientBrush pg(&hp);
            pg.SetCenterColor(Color((int)(70 * helloA), 96, 210, 230));
            Color surround[1] = { Color(0, 96, 210, 230) };
            int n = 1;
            pg.SetSurroundColors(surround, &n);
            g.FillPath(&pg, &hp);
        }
        TextAt(g, hello, RectF(0, 300 * S, (float)W, 46 * S), 28 * S,
               FadeColor(C_TEXT, helloA), FontStyleBold, StringAlignmentCenter,
               StringAlignmentCenter, false);
        TextAt(g, L"SchwaPriv is getting ready", RectF(0, 348 * S, (float)W, 22 * S), 10.5f * S,
               FadeColor(C_CYAN, helloA * 0.9f), FontStyleRegular, StringAlignmentCenter,
               StringAlignmentCenter, false);
    }

    if (loggingA > 0.001f) {
        const wchar_t* word = L"Logging...";
        FontFamily fam(L"Segoe UI");
        Gdiplus::Font f(&fam, 19 * S, FontStyleRegular, UnitPixel);
        RectF bounds;
        g.MeasureString(word, -1, &f, PointF(0, 0), &bounds);
        float gap = 18 * S;
        float total = bounds.Width + gap + 22 * S;
        float startX = cx - total / 2.0f;
        float cyText = 314 * S;

        TextAt(g, word, RectF(startX, cyText - 24 * S, bounds.Width + 4 * S, 48 * S), 19 * S,
               FadeColor(C_TEXT, loggingA), FontStyleRegular, StringAlignmentNear,
               StringAlignmentCenter, false);

        float phase = (float)((GetTickCount64() % 1400) / 1400.0) * 6.2831853f;
        DrawSpinner(g, startX + bounds.Width + gap + 11 * S, cyText, 11 * S, phase, loggingA);
    }

    if (logoA > 0.001f && g_logo && g_logo->GetLastStatus() == Ok) {
        float zoom = 0.90f + 0.10f * EaseOut((float)((t - T_LOGO) / 0.90));
        float baseW = 176 * S;
        float baseH = baseW * (float)g_logo->GetHeight() / (float)g_logo->GetWidth();
        float lw = baseW * zoom, lh = baseH * zoom;
        RectF lr((W - lw) / 2.0f, 30 * S + (baseH - lh) / 2.0f, lw, lh);
        DrawImageFade(g, g_logo, lr, logoA);

        TextAt(g, L"SCHWAPRIV", RectF(0, 126 * S, (float)W, 40 * S), 27 * S,
               FadeColor(C_TEXT, logoA), FontStyleBold, StringAlignmentCenter,
               StringAlignmentNear, false);

        std::wstring spaced;
        const wchar_t* word = L"INTERNAL  ·  COUNTER-STRIKE 2";
        for (const wchar_t* p = word; *p; ++p) {
            spaced += *p;
            if (*p != L' ') spaced += L' ';
        }
        TextAt(g, spaced, RectF(0, 160 * S, (float)W, 22 * S), 9.5f * S,
               FadeColor(C_CYAN, logoA), FontStyleRegular, StringAlignmentCenter,
               StringAlignmentNear, false);
    }
}

static void Paint(HWND hwnd) {
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hwnd, &ps);
    RECT rc;
    GetClientRect(hwnd, &rc);
    int W = rc.right, H = rc.bottom;

    HDC mem = CreateCompatibleDC(hdc);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, W, H);
    HGDIOBJ oldBmp = SelectObject(mem, bmp);

    {
        Graphics g(mem);
        g.SetSmoothingMode(SmoothingModeAntiAlias);
        g.SetTextRenderingHint(TextRenderingHintAntiAliasGridFit);
        g.SetInterpolationMode(InterpolationModeHighQualityBicubic);
        g.SetPixelOffsetMode(PixelOffsetModeHalf);
        g.Clear(Color(C_BG));

        const float S = g_scale;

        /* soft cyan glow at the top */
        {
            RectF glow(0, -140 * S, (float)W, 320 * S);
            LinearGradientBrush lg(glow, Color(60, 60, 210, 230), Color(0, 60, 210, 230), LinearGradientModeVertical);
            g.FillRectangle(&lg, glow);
            RectF halo(-120 * S, -220 * S, W + 240 * S, 380 * S);
            GraphicsPath hp;
            hp.AddEllipse(halo);
            PathGradientBrush pg(&hp);
            pg.SetCenterColor(Color(46, 96, 210, 230));
            Color surround[1] = { Color(0, 96, 210, 230) };
            int cnt = 1;
            pg.SetSurroundColors(surround, &cnt);
            g.FillPath(&pg, &hp);
        }

        /* Everything below is the licence UI; wrapped so it can be composited
         * with a fade alpha while the intro plays. */
        auto DrawMainUi = [&](Graphics& g) {
        const float S = g_scale;

        /* logo */
        if (g_logo && g_logo->GetLastStatus() == Ok) {
            float lw = 176 * S, lh = lw * (float)g_logo->GetHeight() / (float)g_logo->GetWidth();
            RectF lr((W - lw) / 2.0f, 30 * S, lw, lh);
            g.DrawImage(g_logo, lr);
        }

        TextAt(g, L"SCHWAPRIV", RectF(0, 126 * S, (float)W, 40 * S), 27 * S, C_TEXT,
               FontStyleBold, StringAlignmentCenter, StringAlignmentNear, false);

        /* letter-spaced subtitle */
        {
            std::wstring spaced;
            const wchar_t* word = L"INTERNAL  ·  COUNTER-STRIKE 2";
            for (const wchar_t* p = word; *p; ++p) {
                spaced += *p;
                if (*p != L' ') spaced += L' ';
            }
            TextAt(g, spaced, RectF(0, 160 * S, (float)W, 22 * S), 9.5f * S, C_CYAN,
                   FontStyleRegular, StringAlignmentCenter, StringAlignmentNear, false);
        }

        /* close button */
        {
            RECT cr = CloseRect();
            RectF r((float)cr.left, (float)cr.top, (float)(cr.right - cr.left), (float)(cr.bottom - cr.top));
            if (g_hoverBtn == 3) FillRound(g, r, 9 * S, 0x22FFFFFF);
            Pen pen{Color(g_hoverBtn == 3 ? C_DANGER : C_DIM), 1.6f * S};
            float m = 10 * S;
            g.DrawLine(&pen, r.X + m, r.Y + m, r.GetRight() - m, r.GetBottom() - m);
            g.DrawLine(&pen, r.GetRight() - m, r.Y + m, r.X + m, r.GetBottom() - m);
        }

        /* card */
        RectF card(40 * S, 200 * S, (W - 80 * S), 250 * S);
        FillRound(g, card, 18 * S, C_PANEL);
        StrokeRound(g, card, 18 * S, C_BORDER, 1.0f * S);

        if (g_fatal) {
            /* warning medallion */
            RectF med((W / 2.0f) - 32 * S, 222 * S, 64 * S, 64 * S);
            GraphicsPath mp;
            mp.AddEllipse(med);
            PathGradientBrush pg(&mp);
            pg.SetCenterColor(Color(34, 255, 107, 129));
            Color surround[1] = { Color(0, 255, 107, 129) };
            int cnt = 1;
            pg.SetSurroundColors(surround, &cnt);
            g.FillPath(&pg, &mp);
            Pen pen{Color(150, 255, 107, 129), 1.4f * S};
            g.DrawEllipse(&pen, med);

            TextAt(g, L"!", RectF(med.X, med.Y + 2 * S, med.Width, med.Height), 34 * S, C_DANGER,
                   FontStyleBold, StringAlignmentCenter, StringAlignmentCenter, false);
            TextAt(g, g_head, RectF(64 * S, 300 * S, (W - 128 * S), 30 * S), 17 * S, C_TEXT,
                   FontStyleBold, StringAlignmentCenter, StringAlignmentNear, false);

            FontFamily fam(L"Segoe UI");
            Gdiplus::Font df(&fam, 11.5f * S, FontStyleRegular, UnitPixel);
            StringFormat sf;
            sf.SetAlignment(StringAlignmentCenter);
            sf.SetLineAlignment(StringAlignmentNear);
            SolidBrush db{Color(C_MUTED)};
            g.DrawString(g_detail.c_str(), (INT)g_detail.size(), &df,
                         RectF(60 * S, 336 * S, (W - 120 * S), 70 * S), &sf, &db);

            bool hot = g_hoverBtn == 1;
            RectF btn(64 * S, 398 * S, (W - 128 * S), 42 * S);
            FillRound(g, btn, 10 * S, hot ? 0xFF232838 : 0xFF1C202C);
            StrokeRound(g, btn, 10 * S, C_BORDER, 1.0f * S);
            TextAt(g, L"Close", RectF(btn.X, btn.Y, btn.Width, btn.Height), 12.5f * S,
                   C_TEXT, FontStyleRegular, StringAlignmentCenter, StringAlignmentCenter, false);
        } else {
            TextAt(g, L"LICENCE KEY", RectF(64 * S, 222 * S, 300 * S, 18 * S), 9.5f * S, C_CYAN,
                   FontStyleBold, StringAlignmentNear, StringAlignmentNear, false);

            RectF input(64 * S, 246 * S, (W - 128 * S), 48 * S);
            FillRound(g, input, 10 * S, C_INPUT);
            StrokeRound(g, input, 10 * S, (GetFocus() == g_edit) ? C_CYAN_LO : C_BORDER, 1.0f * S);

            bool primaryHot = g_hoverBtn == 1 && !g_busy;
            RectF pr(PrimaryRect().left, PrimaryRect().top,
                     (float)(PrimaryRect().right - PrimaryRect().left),
                     (float)(PrimaryRect().bottom - PrimaryRect().top));
            ARGB top = g_busy ? 0xFF2E3746 : (primaryHot ? C_CYAN_HI : C_CYAN);
            ARGB bottom = g_busy ? 0xFF242B37 : (primaryHot ? C_CYAN : C_CYAN_LO);
            LinearGradientBrush pg2(pr, Color(top), Color(bottom), LinearGradientModeVertical);
            GraphicsPath pp;
            RoundPath(pp, pr, 12 * S);
            g.FillPath(&pg2, &pp);
            if (primaryHot) {
                Pen glow{Color(40, 127, 230, 247), 3.0f * S};
                g.DrawPath(&glow, &pp);
            }

            std::wstring label = g_busy ? (g_activity.empty() ? L"Please wait…" : g_activity)
                                        : (g_success ? L"Close" : L"Login  &  Inject");
            if (!g_busy && !g_success) label = L"Login  &  Inject";
            TextAt(g, label, pr, 13.5f * S, g_busy ? C_MUTED : 0xFF0A0C10,
                   FontStyleBold, StringAlignmentCenter, StringAlignmentCenter, false);

            bool secHot = g_hoverBtn == 2;
            RectF sr(SecondaryRect().left, SecondaryRect().top,
                     (float)(SecondaryRect().right - SecondaryRect().left),
                     (float)(SecondaryRect().bottom - SecondaryRect().top));
            if (secHot) FillRound(g, sr, 10 * S, 0x0FFFFFFF);
            TextAt(g, L"Exit", sr, 11.5f * S, secHot ? C_TEXT : C_MUTED,
                   FontStyleRegular, StringAlignmentCenter, StringAlignmentCenter, false);

            /* indeterminate progress while busy */
            if (g_busy) {
                RectF track(64 * S, 434 * S, (W - 128 * S), 4 * S);
                FillRound(g, track, 2 * S, 0xFF1F2430);
                float phase = (float)((GetTickCount64() - g_startedAt) % 1600) / 1600.0f;
                float bw = track.Width * 0.32f;
                float x = track.X - bw + (track.Width + bw) * phase;
                RectF bar(x, track.Y, bw, track.Height);
                GraphicsPath bp;
                RoundPath(bp, bar, 2 * S);
                g.SetClip(track);
                LinearGradientBrush bb(bar, Color(0, 96, 210, 230), Color(200, 127, 230, 247), LinearGradientModeHorizontal);
                g.FillPath(&bb, &bp);
                g.ResetClip();
            }
        }

        /* status block (the fatal card already carries the message) */
        if (!g_fatal) {
            ARGB dot = g_success ? C_OK : (g_error ? C_DANGER : (g_busy ? C_CYAN : C_DIM));
            {
                RectF halo(48 * S - 7 * S, 476 * S - 7 * S, 14 * S, 14 * S);
                GraphicsPath hp;
                hp.AddEllipse(halo);
                PathGradientBrush pg(&hp);
                pg.SetCenterColor(Color(g_busy || g_success || g_error ? 70 : 30,
                                        GetRValue(dot), GetGValue(dot), GetBValue(dot)));
                Color surround[1] = { Color(0, 0, 0, 0) };
                int cnt = 1;
                pg.SetSurroundColors(surround, &cnt);
                g.FillPath(&pg, &hp);

                SolidBrush sb{Color(dot)};
                g.FillEllipse(&sb, 48 * S - 3.5f * S, 476 * S - 3.5f * S, 7 * S, 7 * S);
            }

            TextAt(g, g_head, RectF(64 * S, 466 * S, (W - 104 * S), 22 * S), 12.5f * S,
                   g_error ? C_DANGER : C_TEXT, FontStyleBold, StringAlignmentNear, StringAlignmentNear, false);
            TextAt(g, g_detail, RectF(64 * S, 490 * S, (W - 104 * S), 58 * S), 10.5f * S, C_MUTED,
                   FontStyleRegular, StringAlignmentNear, StringAlignmentNear, true);
        }

        TextAt(g, fmt(L"schwapriv.cc   ·   HWID locked   ·   v%s", kVersion),
               RectF(0, 622 * S, (float)W, 18 * S), 9.0f * S, C_DIM,
               FontStyleRegular, StringAlignmentCenter, StringAlignmentNear, false);
        TextAt(g, L"Press INSERT in game to open and close the menu.",
               RectF(0, 640 * S, (float)W, 18 * S), 8.5f * S, 0xFF444B5A,
               FontStyleRegular, StringAlignmentCenter, StringAlignmentNear, false);
    };

    /* --- state machine ---------------------------------------------------
     * The whole licence UI is drawn into a separate transparent layer and
     * composited with an alpha ramp, so state 2 -> 3 is one smooth fade. */
    {
        double t = (double)(GetTickCount64() - g_introStart) / 1000.0;
        IntroState st = IntroStateAt(t);

        if (st != INTRO_UI) {
            DrawIntro(g, W, t);
        } else {
            Bitmap ui(W, H, PixelFormat32bppARGB);
            {
                Graphics gu(&ui);
                gu.SetSmoothingMode(SmoothingModeAntiAlias);
                gu.SetTextRenderingHint(TextRenderingHintAntiAliasGridFit);
                gu.SetInterpolationMode(InterpolationModeHighQualityBicubic);
                gu.SetPixelOffsetMode(PixelOffsetModeHalf);
                gu.Clear(Color(0, 0, 0, 0));
                DrawMainUi(gu);
            }

            float a = EaseOut((float)((t - T_UI) / T_FADE));
            ImageAttributes ia;
            ColorMatrix cm = {
                1, 0, 0, 0, 0,
                0, 1, 0, 0, 0,
                0, 0, 1, 0, 0,
                0, 0, 0, Clamp01(a), 0,
                0, 0, 0, 0, 1 };
            ia.SetColorMatrix(&cm, ColorMatrixFlagsDefault, ColorAdjustTypeBitmap);
            g.DrawImage(&ui, RectF(0, 0, (float)W, (float)H), 0, 0, W, H, UnitPixel, &ia);
        }
    }
    }

    BitBlt(hdc, 0, 0, W, H, mem, 0, 0, SRCCOPY);
    SelectObject(mem, oldBmp);
    DeleteObject(bmp);
    DeleteDC(mem);
    EndPaint(hwnd, &ps);
}

/* --------------------------------------------------------------- flow ---- */

static void SetState(bool busy, bool fatal, bool success) {
    g_busy = busy;
    g_fatal = fatal;
    g_success = success;
    bool showEdit = !busy && !fatal && !success && g_introDone;
    EnableWindow(g_edit, showEdit);
    if (g_edit) ShowWindow(g_edit, showEdit ? SW_SHOW : SW_HIDE);
    if (!busy) {
        KillTimer(g_hwnd, 1);
    } else {
        g_startedAt = GetTickCount64();
        SetTimer(g_hwnd, 1, 40, nullptr);
    }
    InvalidateRect(g_hwnd, nullptr, FALSE);
}

static void BeginVerify() {
    if (g_busy) return;
    wchar_t buf[256]{};
    GetWindowTextW(g_edit, buf, 256);
    std::wstring key = Upper(Trim(buf));
    if (key.empty()) {
        PostUi(g_hwnd, WM_APP_ERROR, L"Enter your licence key",
               L"Paste the key you received from SchwaPriv.");
        return;
    }
    g_key = key;
    g_reason.clear();
    g_error = false;
    g_fatal = false;
    g_head = L"Checking your licence";
    g_detail = L"Contacting schwapriv.cc and binding this key to your computer.";
    g_activity = L"Verifying…";
    SetState(true, false, false);

    /* remember it for the next launch, but it is still verified every time */
    std::wstring path = LicenseKeyFile();
    std::string a = W2A(key);
    WriteFileAll(path, a.data(), (DWORD)a.size());

    auto* c = new VerifyCtx{ g_hwnd, key };
    HANDLE h = CreateThread(nullptr, 0, VerifyThread, c, 0, nullptr);
    if (h) CloseHandle(h);
    else delete c;
}

static void StartInjection(const std::wstring& key, bool offline) {
    (void)key;
    g_head = offline ? L"Server unreachable — offline mode" : L"Licence approved";
    g_detail = offline ? L"Your signed key is still valid. Starting Counter-Strike 2…"
                       : L"Welcome back. Starting Counter-Strike 2…";
    g_activity = L"Injecting…";
    SetState(true, false, false);
    PlayRes(IDR_ONAYWAV);
    StartHeartbeatScript();
    HANDLE h = CreateThread(nullptr, 0, InjectThread, g_hwnd, 0, nullptr);
    if (h) CloseHandle(h);
}

static void OnVerified(std::wstring key, bool offline) {
    StartInjection(key, offline);
}

static void OnProgress(const std::wstring& head, const std::wstring& detail) {
    g_head = head;
    g_detail = detail;
    InvalidateRect(g_hwnd, nullptr, FALSE);
}

static void OnError(const std::wstring& head, const std::wstring& detail) {
    g_head = head;
    g_detail = detail;
    bool security = (head == L"Schwa is watching you!") || (head == L"EXPIRED") ||
                    (head == L"Key revoked") || (head == L"Key suspended") ||
                    (head == L"Device blocked");
    PlayRes(IDR_FAILWAV);
    CleanupTemp();
    g_error = true;
    SetState(false, security, false);
    if (security) {
        g_detail += L"\n\nThis window closes automatically.";
        g_autoCloseAt = GetTickCount64() + 8000;
        SetTimer(g_hwnd, 2, 200, nullptr);
    } else {
        g_detail += L"  Press Login & Inject to try again.";
    }
    InvalidateRect(g_hwnd, nullptr, FALSE);
}

/* --------------------------------------------------------------- wndproc - */

static LRESULT CALLBACK EditProc(HWND hwnd, UINT msg, WPARAM w, LPARAM l) {
    if (msg == WM_KEYDOWN) {
        if (w == VK_RETURN) { BeginVerify(); return 0; }
        if (w == VK_ESCAPE) { PostMessageW(g_hwnd, WM_CLOSE, 0, 0); return 0; }
    }
    if (msg == WM_CHAR) {
        wchar_t c = (wchar_t)w;
        if (c < 32) return CallWindowProcW(g_oldEditProc, hwnd, msg, w, l);
        if (c >= L'a' && c <= L'z') c = (wchar_t)(c - 32);
        if (c == L'-' || (c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'F'))
            return CallWindowProcW(g_oldEditProc, hwnd, msg, (WPARAM)c, l);
        return 0;
    }
    return CallWindowProcW(g_oldEditProc, hwnd, msg, w, l);
}

static void HandleClick() {
    if (g_fatal) {
        PostMessageW(g_hwnd, WM_CLOSE, 0, 0);
        return;
    }
    if (g_success) {
        PostMessageW(g_hwnd, WM_CLOSE, 0, 0);
        return;
    }
    BeginVerify();
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM w, LPARAM l) {
    switch (msg) {
    case WM_CREATE: {
        HDC dc = GetDC(hwnd);
        g_dpi = (float)GetDeviceCaps(dc, LOGPIXELSX);
        ReleaseDC(hwnd, dc);
        g_scale = g_dpi / 96.0f;

        NONCLIENTMETRICSW ncm{ sizeof(ncm) };
        SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0);
        ncm.lfMessageFont.lfHeight = (LONG)(-16 * g_scale);
        wcscpy_s(ncm.lfMessageFont.lfFaceName, L"Consolas");
        g_editFont = CreateFontIndirectW(&ncm.lfMessageFont);

        RECT er = EditRect();
        g_edit = CreateWindowExW(0, L"EDIT", L"",
                                 WS_CHILD | ES_AUTOHSCROLL | ES_LEFT,
                                 er.left, er.top, er.right - er.left, er.bottom - er.top,
                                 hwnd, (HMENU)IDC_KEY, g_inst, nullptr);
        SendMessageW(g_edit, WM_SETFONT, (WPARAM)g_editFont, TRUE);
        SendMessageW(g_edit, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(0, 0));
        SendMessageW(g_edit, EM_SETCUEBANNER, FALSE, (LPARAM)L"SP-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX");
        SetWindowTheme(g_edit, L"DarkMode_Explorer", nullptr);
        g_oldEditProc = (WNDPROC)SetWindowLongPtrW(g_edit, GWLP_WNDPROC, (LONG_PTR)EditProc);

        g_panelBrush = CreateSolidBrush(RGB(20, 22, 31));
        g_inputBrush = CreateSolidBrush(RGB(26, 29, 39));

        /* opening animation: timers drive 0 -> 1 -> 2 -> 3 (40 ms ticks) */
        g_introStart = GetTickCount64();
        g_introDone = false;
        SetTimer(hwnd, 1, 40, nullptr);

        /* Prefill the key: SCHWA_AUTO_KEY for tests, otherwise this product's saved
           key file. If the file was deleted we simply leave the field empty so
           the user is asked for a key again. */
        {
            wchar_t autoKey[256]{};
            bool prefill = false;
            if (GetEnvironmentVariableW(L"SCHWA_AUTO_KEY", autoKey, 256) && autoKey[0]) {
                SetWindowTextW(g_edit, autoKey);
                prefill = true;
            } else {
                std::string saved;
                if (ReadFileAll(LicenseKeyFile(), saved) && !saved.empty()) {
                    std::wstring wk;
                    for (unsigned char ch : saved) {
                        if (ch == '\r' || ch == '\n' || ch == ' ' || ch == '\t') continue;
                        wk += (wchar_t)ch;
                    }
                    if (!wk.empty()) {
                        SetWindowTextW(g_edit, wk.c_str());
                        prefill = true;
                    }
                }
            }
            if (prefill) {
                g_introStart = GetTickCount64() - 20000;  /* skip the intro */
                PostMessageW(hwnd, WM_APP_AUTOSTART, 0, 0);
            }
        }
        return 0;
    }
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)w;
        SetTextColor(dc, RGB(244, 245, 248));
        SetBkColor(dc, RGB(26, 29, 39));
        return (LRESULT)g_inputBrush;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT:
        Paint(hwnd);
        return 0;
    case WM_MOUSEMOVE: {
        POINT p{ GET_X_LPARAM(l), GET_Y_LPARAM(l) };
        if (!g_introDone) {
            if (g_hoverBtn != -1) { g_hoverBtn = -1; InvalidateRect(hwnd, nullptr, FALSE); }
            SetCursor(LoadCursorW(nullptr, IDC_ARROW));
            return 0;
        }
        int hot = -1;
        if (InRect(CloseRect(), p)) hot = 3;
        else if (InRect(PrimaryRect(), p) && !g_busy) hot = 1;
        else if (InRect(SecondaryRect(), p) && !g_fatal && !g_success) hot = 2;
        if (g_fatal && InRect(PrimaryRect(), p)) hot = 1;
        if (hot != g_hoverBtn) {
            g_hoverBtn = hot;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, hwnd, 0 };
        TrackMouseEvent(&tme);
        HCURSOR cur = hot >= 0 ? LoadCursorW(nullptr, IDC_HAND) : LoadCursorW(nullptr, IDC_ARROW);
        SetCursor(cur);
        return 0;
    }
    case WM_MOUSELEAVE:
        if (g_hoverBtn != -1) {
            g_hoverBtn = -1;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    case WM_LBUTTONDOWN: {
        POINT p{ GET_X_LPARAM(l), GET_Y_LPARAM(l) };
        if (InRect(CloseRect(), p)) {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
            return 0;
        }
        if (!g_introDone) {
            if (p.y < (LONG)(196 * g_scale)) {
                ReleaseCapture();
                SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
            }
            return 0;
        }
        if (InRect(PrimaryRect(), p)) {
            g_pressed = true;
            SetCapture(hwnd);
            return 0;
        }
        if (InRect(SecondaryRect(), p) && !g_fatal && !g_success) {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
            return 0;
        }
        if (p.y < (LONG)(196 * g_scale)) {
            ReleaseCapture();
            SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
        }
        return 0;
    }
    case WM_LBUTTONUP: {
        if (g_pressed) {
            g_pressed = false;
            ReleaseCapture();
            POINT p{ GET_X_LPARAM(l), GET_Y_LPARAM(l) };
            if (InRect(PrimaryRect(), p)) HandleClick();
        }
        return 0;
    }
    case WM_TIMER:
        if (w == 1) {
            double t = (double)(GetTickCount64() - g_introStart) / 1000.0;
            if (!g_introDone && t >= T_UI + 0.30) {
                g_introDone = true;
                if (!g_busy && !g_fatal && !g_success) {
                    ShowWindow(g_edit, SW_SHOW);
                    SetFocus(g_edit);
                }
            }
            /* the intro needs 25 fps; once it is over, only the busy bar does */
            if (g_introDone && t >= T_UI + T_FADE + 0.25 && !g_busy)
                KillTimer(hwnd, 1);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        if (w == 2 && g_autoCloseAt && GetTickCount64() >= g_autoCloseAt) {
            KillTimer(hwnd, 2);
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
        return 0;
    case WM_APP_PROGRESS: {
        auto* s = (std::wstring*)l;
        OnProgress(s[0], s[1]);
        delete[] s;
        return 0;
    }
    case WM_APP_ERROR: {
        auto* s = (std::wstring*)l;
        OnError(s[0], s[1]);
        delete[] s;
        return 0;
    }
    case WM_APP_VERIFIED: {
        auto* s = (std::wstring*)l;
        std::wstring key = s[0];
        bool offline = s[1] == L"offline";
        delete[] s;
        if (key.empty()) {
            /* signal from the injection thread: it is done. Close the loader so
             * no process keeps the cheat module mapped while the game runs; the
             * detached heartbeat keeps the session alive. */
            if (g_busy) {
                g_busy = false;
                g_success = true;
                g_error = false;
                g_head = L"Menu loaded";
                g_detail = L"Press INSERT inside Counter-Strike 2. This window closes by itself in a few seconds.";
                g_activity.clear();
                SetState(false, false, true);
                SetWindowTextW(g_edit, L"");
                g_autoCloseAt = GetTickCount64() + 9000;
                SetTimer(hwnd, 2, 250, nullptr);
            }
            return 0;
        }
        OnVerified(key, offline);
        return 0;
    }
    case WM_APP_DENIED: {
        auto* s = (std::wstring*)l;
        std::wstring reason = s ? s[0] : L"denied";
        delete[] s;
        std::wstring gateHead, gateDetail;
        if (FillGateMessage(reason, gateHead, gateDetail)) {
            g_head = gateHead;
            g_detail = gateDetail;
        } else {
            g_head = L"Licence no longer valid";
            g_detail = L"The server refused the heartbeat (" + reason +
                       L"). The game is being closed. Contact " + std::wstring(kDiscord) + L".";
        }
        PlayRes(IDR_FAILWAV);
        TerminateGame();
        g_error = true;
        g_fatal = true;
        g_busy = false;
        g_autoCloseAt = GetTickCount64() + 9000;
        SetTimer(hwnd, 2, 200, nullptr);
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    case WM_APP_CLOSEME:
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
        return 0;
    case WM_APP_AUTOSTART:
        BeginVerify();
        return 0;
    case WM_KEYDOWN:
        if (w == VK_RETURN) BeginVerify();
        if (w == VK_ESCAPE) PostMessageW(hwnd, WM_CLOSE, 0, 0);
        return 0;
    case WM_SETCURSOR:
        if (LOWORD(l) == HTCLIENT) return TRUE;
        break;
    case WM_CLOSE:
        if (!g_busy) CleanupTemp();
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (g_editFont) DeleteObject(g_editFont);
        if (g_panelBrush) DeleteObject(g_panelBrush);
        if (g_inputBrush) DeleteObject(g_inputBrush);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, w, l);
}

/* ---------------------------------------------------------------- cli ---- */

static void ConsoleWrite(const wchar_t* text) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h && h != INVALID_HANDLE_VALUE) {
        DWORD mode = 0;
        if (GetConsoleMode(h, &mode)) {
            DWORD n = 0;
            WriteConsoleW(h, text, (DWORD)wcslen(text), &n, nullptr);
        } else {
            std::string a = W2A(text);
            DWORD written = 0;
            WriteFile(h, a.data(), (DWORD)a.size(), &written, nullptr);
        }
    }
    /* GUI-subsystem apps are awkward to capture; keep a file copy for tests. */
    wchar_t tmp[MAX_PATH]{};
    if (GetTempPathW(MAX_PATH, tmp)) {
        std::wstring path = std::wstring(tmp) + L"schwa-cli.txt";
        std::string a = W2A(text);
        HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                               nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(f, a.data(), (DWORD)a.size(), &written, nullptr);
            CloseHandle(f);
        }
    }
}

static int CliMode(int argc, wchar_t** argv) {
    if (argc < 2) return -1;
    AttachConsole(ATTACH_PARENT_PROCESS);
    std::wstring cmd = argv[1];

    if (cmd == L"--hwid") {
        std::wstring out = L"HWID=" + A2W(MachineHwid()) + L"\r\nPARTS=" + A2W(HwidPartsJson()) + L"\r\n";
        ConsoleWrite(out.c_str()); OutputDebugStringW(out.c_str());
        return 0;
    }
    if (cmd == L"--verify" && argc >= 3) {
        std::wstring key = Upper(Trim(argv[2]));
        KeyInfo info = ParseKey(key);
        if (!info.valid) {
            ConsoleWrite(L"OFFLINE=invalid_key\r\nRESULT=denied\r\n");
            return 3;
        }
        std::string hwid = MachineHwid();
        std::string body = "{\"key\":\"" + W2A(key) + "\",\"hwid\":\"" + hwid +
                           "\",\"product\":\"" + W2A(kProduct) + "\",\"version\":\"" + W2A(kVersion) +
                           "\",\"platform\":\"win32\"" + HwidPartsJson() + "}";
        std::string out;
        int status = HttpPostJson(std::wstring(kBaseUrl) + L"/api/verify", body, out);
        std::string reason = JsonStr(out, "reason");
        std::wstring line = fmt(L"HTTP=%d\r\nREASON=%s\r\nHWID=%s\r\nBODY=%s\r\n",
                                status, A2W(reason).c_str(), A2W(hwid).c_str(), A2W(out).c_str());
        ConsoleWrite(line.c_str());
        OutputDebugStringW(line.c_str());
        if (status == 200) return 0;
        if (status == 403) return 3;
        return 4;
    }
    if (cmd == L"--inject" && argc >= 4) {
        DWORD pid = (DWORD)wcstoul(argv[2], nullptr, 10);
        std::wstring dllPath = argv[3];
        std::wstring why;
        bool ok = InjectClient(pid, dllPath, &why);
        std::wstring out = (ok ? L"INJECT=ok " : L"INJECT=failed ") + why + L"\r\n";
        ConsoleWrite(out.c_str());
        OutputDebugStringW(out.c_str());
        return ok ? 0 : 1;
    }
    if (cmd == L"--inject-nt" && argc >= 4) {
        DWORD pid = (DWORD)wcstoul(argv[2], nullptr, 10);
        std::wstring dllPath = argv[3];
        std::wstring why;
        bool ok = InjectDllNative(pid, dllPath, &why);
        std::wstring out = (ok ? L"INJECTNT=ok " : L"INJECTNT=failed ") + why + L"\r\n";
        ConsoleWrite(out.c_str());
        OutputDebugStringW(out.c_str());
        return ok ? 0 : 1;
    }
    if (cmd == L"--stage") {
        std::wstring d = MakeStageDir();
        std::wstring out = L"STAGE=" + d + L"\r\n";
        ConsoleWrite(out.c_str());
        return d.empty() ? 1 : 0;
    }
    return -1;
}

/* ---------------------------------------------------------------- main --- */

static bool IsElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elev{};
    DWORD size = sizeof(elev);
    bool ok = GetTokenInformation(token, TokenElevation, &elev, size, &size) && elev.TokenIsElevated;
    CloseHandle(token);
    return ok;
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, LPWSTR, int) {
    g_inst = inst;
    g_debugger = schwa::harden();

    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    int cli = CliMode(argc, argv);
    if (argv) LocalFree(argv);
    if (cli >= 0) return cli;

    if (!IsElevated() && GetEnvironmentVariableW(L"SCHWA_NO_ELEVATE", nullptr, 0) == 0) {
        wchar_t exe[MAX_PATH];
        GetModuleFileNameW(nullptr, exe, MAX_PATH);
        SHELLEXECUTEINFOW sei{ sizeof(sei) };
        sei.lpVerb = L"runas";
        sei.lpFile = exe;
        sei.nShow = SW_SHOWNORMAL;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        if (ShellExecuteExW(&sei)) {
            if (sei.hProcess) CloseHandle(sei.hProcess);
            return 0;
        }
        MessageBoxW(nullptr, L"SchwaPriv CS2 needs administrator rights to attach to the game.",
                    L"SchwaPriv", MB_ICONERROR | MB_OK);
        return 1;
    }

    if (!RunSelfUpdate()) return 0;

    GdiplusStartupInput gsi;
    ULONG_PTR token = 0;
    if (GdiplusStartup(&token, &gsi, nullptr) != Ok) {
        MessageBoxW(nullptr, L"Could not start the graphics layer.", L"SchwaPriv", MB_ICONERROR);
        return 1;
    }
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    INITCOMMONCONTROLSEX icc{ sizeof(icc), ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);
    LoadLogo();

    WNDCLASSEXW wc{ sizeof(wc) };
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(IDR_APPICON));
    wc.hIconSm = wc.hIcon;
    wc.lpszClassName = L"sp_ui_host";
    wc.hbrBackground = nullptr;
    if (!RegisterClassExW(&wc)) {
        GdiplusShutdown(token);
        return 1;
    }

    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    HDC dc = GetDC(nullptr);
    float dpi = (float)GetDeviceCaps(dc, LOGPIXELSX);
    ReleaseDC(nullptr, dc);
    float sc = dpi / 96.0f;
    int W = (int)(580 * sc), H = (int)(670 * sc);

    g_hwnd = CreateWindowExW(WS_EX_APPWINDOW,
                             L"sp_ui_host", L"SchwaPriv CS2",
                             WS_POPUP | WS_MINIMIZEBOX,
                             (sw - W) / 2, (sh - H) / 2, W, H,
                             nullptr, nullptr, inst, nullptr);
    if (!g_hwnd) {
        GdiplusShutdown(token);
        return 1;
    }

    HRGN region = CreateRoundRectRgn(0, 0, W + 1, H + 1, (int)(20 * sc), (int)(20 * sc));
    SetWindowRgn(g_hwnd, region, TRUE);
    BOOL dark = TRUE;
    DwmSetWindowAttribute(g_hwnd, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &dark, sizeof(dark));
    ShowWindow(g_hwnd, SW_SHOW);
    UpdateWindow(g_hwnd);
    SetForegroundWindow(g_hwnd);

    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }

    CleanupTemp();
    if (g_logo) { delete g_logo; g_logo = nullptr; }
    GdiplusShutdown(token);
    return 0;
}
