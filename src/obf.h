/* schwa_obf.h - SchwaPriv binary hardening.
 *
 * Header-only helpers shared by every SchwaPriv desktop product:
 *
 *   - Compile-time string encryption. SCHWA_W("...") / SCHWA_A("...") turn a
 *     literal into an XOR-ciphertext array at compile time; the plaintext never
 *     appears in the .rdata section, so `strings SchwaSpoofer.exe` no longer
 *     reveals the HMAC secret, the API base URL or the endpoint paths.
 *   - Runtime anti-debug (PEB, NtQueryInformationProcess, hardware breakpoints).
 *
 * The build seed below is what rotates the ciphertext: bump it to change all
 * encrypted bytes at once.
 */
#pragma once
#ifndef SCHWA_OBF_H
#define SCHWA_OBF_H

#include <windows.h>
#include <array>
#include <string>
#include <cstdint>
#include <cstddef>

namespace schwa {

/* ------------------------------------------------------------- string obf -- */

#ifdef SCHWA_OBF_SEED
constexpr uint32_t obf_seed = (uint32_t)(SCHWA_OBF_SEED);
#else
constexpr uint32_t obf_seed = 0x9E3779B9u;
#endif

constexpr uint32_t obf_key(std::size_t i) {
    uint32_t x = obf_seed ^ (uint32_t)((i + 1) * 2654435761u);
    x ^= x >> 13;
    x *= 1274126177u;
    x ^= x >> 16;
    return x & 0xFFFFu;
}

template <std::size_t N>
constexpr std::array<wchar_t, N> obf_enc_w(const wchar_t (&s)[N]) {
    std::array<wchar_t, N> a{};
    for (std::size_t i = 0; i < N; ++i)
        a[i] = (wchar_t)((uint16_t)s[i] ^ (uint16_t)obf_key(i));
    return a;
}

template <std::size_t N>
constexpr std::array<char, N> obf_enc_a(const char (&s)[N]) {
    std::array<char, N> a{};
    for (std::size_t i = 0; i < N; ++i)
        a[i] = (char)((uint8_t)s[i] ^ (uint8_t)obf_key(i));
    return a;
}

inline std::wstring obf_dec_w(const wchar_t* p, std::size_t n) {
    std::wstring s;
    s.resize(n);
    for (std::size_t i = 0; i < n; ++i)
        s[i] = (wchar_t)((uint16_t)p[i] ^ (uint16_t)obf_key(i));
    return s;
}

inline std::string obf_dec_a(const char* p, std::size_t n) {
    std::string s;
    s.resize(n);
    for (std::size_t i = 0; i < n; ++i)
        s[i] = (char)((uint8_t)p[i] ^ (uint8_t)obf_key(i));
    return s;
}

/* Decrypt once into a function-local static, return a stable pointer. */
#define SCHWA_W(s)                                                              \
    ([]() -> const wchar_t* {                                                   \
        static constexpr auto _e = ::schwa::obf_enc_w(s);                       \
        static const std::wstring _s = ::schwa::obf_dec_w(_e.data(), _e.size());\
        return _s.c_str();                                                      \
    }())

#define SCHWA_A(s)                                                              \
    ([]() -> const char* {                                                      \
        static constexpr auto _e = ::schwa::obf_enc_a(s);                       \
        static const std::string _s = ::schwa::obf_dec_a(_e.data(), _e.size()); \
        return _s.c_str();                                                      \
    }())

/* Decrypt into a value (used when a std::wstring/std::string is wanted). */
#define SCHWA_WS(s)                                                             \
    ([]() -> std::wstring {                                                     \
        static constexpr auto _e = ::schwa::obf_enc_w(s);                       \
        static const std::wstring _s = ::schwa::obf_dec_w(_e.data(), _e.size());\
        return _s;                                                              \
    }())

#define SCHWA_AS(s)                                                             \
    ([]() -> std::string {                                                      \
        static constexpr auto _e = ::schwa::obf_enc_a(s);                       \
        static const std::string _s = ::schwa::obf_dec_a(_e.data(), _e.size()); \
        return _s;                                                              \
    }())

/* ------------------------------------------------------------- anti-debug -- */

typedef LONG(NTAPI* schwa_NtQIP)(HANDLE, unsigned long, void*, unsigned long, unsigned long*);

inline bool schwa_nt_debugger() {
    static schwa_NtQIP fn = nullptr;
    static bool resolved = false;
    if (!resolved) {
        resolved = true;
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll) fn = (schwa_NtQIP)GetProcAddress(ntdll, "NtQueryInformationProcess");
    }
    if (!fn) return false;
    DWORD_PTR port = 0;
    unsigned long ret = 0;
    if (fn(GetCurrentProcess(), 7 /*ProcessDebugPort*/, &port, sizeof(port), &ret) == 0 && port)
        return true;
    unsigned long flags = 1;
    if (fn(GetCurrentProcess(), 0x1F /*ProcessDebugFlags*/, &flags, sizeof(flags), &ret) == 0 && flags == 0)
        return true;
    HANDLE dbg = nullptr;
    if (fn(GetCurrentProcess(), 0x1E /*ProcessDebugObjectHandle*/, &dbg, sizeof(dbg), &ret) == 0 && dbg)
        return true;
    return false;
}

inline bool schwa_hw_breakpoints() {
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(GetCurrentThread(), &ctx))
        return ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3;
    return false;
}

inline bool debugger_present() {
    if (IsDebuggerPresent()) return true;
    BOOL remote = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote);
    if (remote) return true;
    if (schwa_nt_debugger()) return true;
    if (schwa_hw_breakpoints()) return true;
    return false;
}

/* Called once at startup. Returns true when a debugger looks present. Products
 * use this to refuse the offline licence-grace path, so a patcher running under
 * a debugger cannot bypass the server check. */
inline bool harden() {
    return debugger_present();
}

} /* namespace schwa */

#endif /* SCHWA_OBF_H */
