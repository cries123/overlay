#pragma once
#include <cstddef>
#include <cstdint>

// Compile-time XOR string encryption.
// Strings are encrypted in .rdata at compile time and decrypted on the stack at runtime.

namespace enc_detail {

constexpr uint8_t SEED = 0x5A;

constexpr uint8_t key_byte(size_t i, uint8_t seed) {
    uint8_t k = static_cast<uint8_t>(seed ^ (i * 0x9E + 0x37));
    k ^= static_cast<uint8_t>((i >> 3) * 0xC1);
    return k ? k : 1;
}

// --- narrow (char) strings ---

template<size_t N>
struct encrypted_string {
    char data[N];
    uint8_t seed;

    constexpr encrypted_string(const char (&s)[N], uint8_t sd = SEED)
        : data{}, seed(sd) {
        for (size_t i = 0; i < N; ++i)
            data[i] = static_cast<char>(s[i] ^ key_byte(i, sd));
    }
};

template<size_t N>
struct decrypted_string {
    char buf[N];
    decrypted_string(const encrypted_string<N>& e) {
        for (size_t i = 0; i < N; ++i)
            buf[i] = static_cast<char>(e.data[i] ^ key_byte(i, e.seed));
    }
    operator const char*() const { return buf; }
    const char* c_str() const { return buf; }
};

// --- wide (wchar_t) strings ---

template<size_t N>
struct encrypted_wstring {
    wchar_t data[N];
    uint8_t seed;

    constexpr encrypted_wstring(const wchar_t (&s)[N], uint8_t sd = SEED)
        : data{}, seed(sd) {
        for (size_t i = 0; i < N; ++i) {
            uint8_t k = key_byte(i, sd);
            data[i] = static_cast<wchar_t>(s[i] ^ k);
        }
    }
};

template<size_t N>
struct decrypted_wstring {
    wchar_t buf[N];
    decrypted_wstring(const encrypted_wstring<N>& e) {
        for (size_t i = 0; i < N; ++i) {
            uint8_t k = key_byte(i, e.seed);
            buf[i] = static_cast<wchar_t>(e.data[i] ^ k);
        }
    }
    operator const wchar_t*() const { return buf; }
    const wchar_t* c_str() const { return buf; }
};

} // namespace enc_detail

// Usage: ENC("string") -> const char*   (stack-decrypted, no plaintext in binary)
//        WENC(L"string") -> const wchar_t*
#define ENC(s)  (enc_detail::decrypted_string(enc_detail::encrypted_string<sizeof(s)>(s)).buf)
#define WENC(s) (enc_detail::decrypted_wstring(enc_detail::encrypted_wstring<sizeof(s)/sizeof(wchar_t)>(s)).buf)
