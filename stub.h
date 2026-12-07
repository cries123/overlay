#pragma once
#include <stdint.h>

struct stub_ctx {
    uint64_t ga_base;
    uint64_t fn_domain_get;
    uint64_t fn_thread_attach;
    uint64_t fn_thread_detach;
    uint64_t fn_domain_assembly_open;
    uint64_t fn_assembly_get_image;
    uint64_t fn_class_from_name;
    uint64_t fn_class_get_type;
    uint64_t fn_type_get_object;
    uint64_t fn_find_any;
    uint64_t out[8];
    uint32_t max_stage;
    uint32_t stub_rc;
};

// out[] layout (stage 4):
//  [0] UnityEntry instance
//  [1] Game
//  [2] BattleModel
//  [3] WorldEntitiesModel
//  [4] Dictionary<int,BattleCharacterModel>
//  [5] dict count (as uint32 in low bits)
//  [6] BattleCameraModel
//  [7] BattleCharacterModel (self)

// Bisect stages:
//  0 — write constant 0xDEAD, return (proves call mechanism)
//  1 — domain_get only
//  2 — domain_get only (attach deferred to stage 4)
//  3 — domain_assembly_open + assembly_get_image + class_from_name (no attach)
//  4 — full chain: attach just before find_any, detach only on success

#pragma section("STUB", read, execute)
#pragma comment(linker, "/INCLUDE:stub_entry")

// XOR key for STUB-section strings (single-byte, non-zero)
#define STUB_XOR_KEY 0x4B

#define STUB_ENC(c) ((char)((c) ^ STUB_XOR_KEY))
__declspec(allocate("STUB")) const char k_asm[]  = { STUB_ENC('G'), STUB_ENC('a'), STUB_ENC('m'), STUB_ENC('e'), STUB_ENC('.'), STUB_ENC('d'), STUB_ENC('l'), STUB_ENC('l'), STUB_ENC('\0') };
__declspec(allocate("STUB")) const char k_asm2[] = { STUB_ENC('G'), STUB_ENC('a'), STUB_ENC('m'), STUB_ENC('e'), STUB_ENC('\0') };
__declspec(allocate("STUB")) const char k_ns[]   = { STUB_ENC('S'), STUB_ENC('t'), STUB_ENC('a'), STUB_ENC('r'), STUB_ENC('t'), STUB_ENC('\0') };
__declspec(allocate("STUB")) const char k_name[] = { STUB_ENC('U'), STUB_ENC('n'), STUB_ENC('i'), STUB_ENC('t'), STUB_ENC('y'), STUB_ENC('E'), STUB_ENC('n'), STUB_ENC('t'), STUB_ENC('r'), STUB_ENC('y'), STUB_ENC('\0') };

#pragma code_seg(push, "STUB")

typedef void*  (*fn_domain_get)(void);
typedef void*  (*fn_thread_attach)(void*);
typedef void   (*fn_thread_detach)(void*);
typedef void*  (*fn_domain_assembly_open)(void*, const char*);
typedef void*  (*fn_assembly_get_image)(void*);
typedef void*  (*fn_class_from_name)(void*, const char*, const char*);
typedef void*  (*fn_class_get_type)(void*);
typedef void*  (*fn_type_get_object)(void*);
typedef void*  (*fn_find_any)(void*, void*);

__declspec(allocate("STUB")) static void stub_decrypt(char* dst, const char* src, int maxlen)
{
    for (int i = 0; i < maxlen; i++) {
        dst[i] = src[i] ^ STUB_XOR_KEY;
        if (!dst[i]) break;
    }
}

extern "C" __declspec(noinline) int __stdcall stub_entry(void* param)
{
    stub_ctx* c = (stub_ctx*)param;
    volatile uint64_t* o = c->out;
    for (int i = 0; i < 8; i++) o[i] = 0;
    uint32_t stage = c->max_stage;

    volatile uint32_t* rc = &c->stub_rc;
    *rc = 0xFF;

    if (stage == 0) {
        o[0] = 0xDEAD;
        *rc = 0;
        return 0;
    }

    void* domain = ((fn_domain_get)c->fn_domain_get)();
    if (!domain) { *rc = 1; return 1; }
    o[0] = (uint64_t)domain;
    if (stage == 1) { *rc = 0; return 0; }

    if (stage == 2) { *rc = 0; return 0; }

    /* decrypt stub strings on stack */
    char d_asm[16], d_asm2[8], d_ns[8], d_name[16];
    stub_decrypt(d_asm,  k_asm,  sizeof(d_asm));
    stub_decrypt(d_asm2, k_asm2, sizeof(d_asm2));
    stub_decrypt(d_ns,   k_ns,   sizeof(d_ns));
    stub_decrypt(d_name, k_name, sizeof(d_name));

    /* stage 3+: chain (no attach until stage 4 find_any) */
    void* asm_ = ((fn_domain_assembly_open)c->fn_domain_assembly_open)(domain, d_asm);
    if (!asm_) {
        asm_ = ((fn_domain_assembly_open)c->fn_domain_assembly_open)(domain, d_asm2);
        if (!asm_) { *rc = 3; return 3; }
    }
    void* img = ((fn_assembly_get_image)c->fn_assembly_get_image)(asm_);
    if (!img) { *rc = 4; return 4; }
    void* klass = ((fn_class_from_name)c->fn_class_from_name)(img, d_ns, d_name);
    if (!klass) { *rc = 5; return 5; }
    if (stage == 3) {
        o[0] = (uint64_t)klass;
        o[1] = (uint64_t)img;
        o[2] = (uint64_t)asm_;
        *rc = 0;
        return 0;
    }

    /* stage 4: full chain — attach just before find_any, detach only on success */
    void* type = ((fn_class_get_type)c->fn_class_get_type)(klass);
    if (!type) { *rc = 6; return 6; }
    void* tobj = ((fn_type_get_object)c->fn_type_get_object)(type);
    if (!tobj) { *rc = 6; return 6; }

    void* thread = ((fn_thread_attach)c->fn_thread_attach)(domain);

    void* obj = ((fn_find_any)c->fn_find_any)(tobj, nullptr);
    o[1] = (uint64_t)obj;
    if (!obj) { *rc = 7; return 7; }
    if (*(void**)obj != klass) { *rc = 8; return 8; }

    void* game = *(void**)((char*)obj + 0x28);
    if (!game) { *rc = 9; return 9; }
    void* gm = *(void**)((char*)game + 0xD8);
    if (!gm) { *rc = 9; return 9; }
    void* bm = *(void**)((char*)gm + 0x10);
    if (!bm) { *rc = 10; return 10; }
    void* bem = *(void**)((char*)bm + 0x90);
    if (!bem) { *rc = 11; return 11; }
    void* wem = *(void**)((char*)bem + 0x60);
    if (!wem) { *rc = 11; return 11; }
    void* dict = *(void**)((char*)wem + 0x18);
    if (!dict) { *rc = 11; return 11; }
    int32_t cnt = *(int32_t*)((char*)dict + 0x20);
    if (cnt < 1 || cnt > 512) { *rc = 12; return 12; }

    o[0] = (uint64_t)obj;
    o[1] = (uint64_t)game;
    o[2] = (uint64_t)bm;
    o[3] = (uint64_t)wem;
    o[4] = (uint64_t)dict;
    o[5] = (uint32_t)cnt;

    void* cam = *(void**)((char*)bm + 0x358);
    o[6] = (uint64_t)cam;

    // walk dict for self: match id from static self
    char* entries = (char*)*(void**)((char*)dict + 0x18);
    if (entries) {
        for (int i = 0; i < cnt && i < 64; i++) {
            void* bc = *(void**)(entries + 0x20 + i * 24 + 0x10);
            if (!bc) continue;
            int32_t eid = *(int32_t*)((char*)bc + 0x38);
            if (eid > 0 && eid < 100000) {
                o[7] = (uint64_t)bc;
                break;
            }
        }
    }

    if (thread) ((fn_thread_detach)c->fn_thread_detach)(thread);
    *rc = 0;
    return 0;
}

#pragma code_seg(pop)

static bool find_stub_section(const void** out, size_t* out_size)
{
    const unsigned char* base = (const unsigned char*)GetModuleHandleW(nullptr);
    const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const IMAGE_NT_HEADERS* nt = (const IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    const IMAGE_SECTION_HEADER* s = IMAGE_FIRST_SECTION(nt);
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; i++, s++) {
        if (!memcmp(s->Name, "STUB", 4) && s->Name[4] == 0) {
            *out = base + s->VirtualAddress;
            *out_size = s->Misc.VirtualSize;
            return true;
        }
    }
    return false;
}
