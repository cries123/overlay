#pragma once
#include <stdint.h>

struct stub_ctx {
    uint64_t ga_base;
    uint64_t fn_domain_get;
    uint64_t fn_thread_attach;
    uint64_t fn_domain_get_assemblies;
    uint64_t fn_assembly_get_image;
    uint64_t fn_class_from_name;
    uint64_t fn_class_get_type;
    uint64_t fn_type_get_object;
    uint64_t fn_find_any;
    uint64_t out[8];
    uint32_t max_stage;
    uint32_t pad_;
};

// out[] layout:
//  [0] UnityEntry instance  (stage 4+)  /  0xDEAD (stage 0)  /  domain ptr (stage 1-3)
//  [1] Game
//  [2] BattleModel
//  [3] WorldEntitiesModel
//  [4] Dictionary<int,BattleCharacterModel>
//  [5] dict count (as uint32 in low bits)
//  [6] BattleCameraModel
//  [7] BattleCharacterModel (self)

// Bisect stages:
//  0 — write constant to out[0], return (proves call mechanism + blob/entry offset)
//  1 — domain_get only
//  2 — domain_get + thread_attach
//  3 — domain_get + thread_attach + class resolution loop
//  4 — full chain: class_get_type + type_get_object + find_any + chain walk

#pragma section("STUB", read, execute)
#pragma comment(linker, "/INCLUDE:stub_entry")

__declspec(allocate("STUB")) const char k_ns[]   = "Game";
__declspec(allocate("STUB")) const char k_name[] = "UnityEntry";

#pragma code_seg(push, "STUB")

typedef void*  (*fn_domain_get)(void);
typedef void*  (*fn_thread_attach)(void*);
typedef void** (*fn_get_assemblies)(void*, size_t*);
typedef void*  (*fn_assembly_get_image)(void*);
typedef void*  (*fn_class_from_name)(void*, const char*, const char*);
typedef void*  (*fn_class_get_type)(void*);
typedef void*  (*fn_type_get_object)(void*);
typedef void*  (*fn_find_any)(void*);

extern "C" __declspec(noinline) int __stdcall stub_entry(stub_ctx* c)
{
    uint64_t* o = c->out;
    for (int i = 0; i < 8; i++) o[i] = 0;
    uint32_t stage = c->max_stage;

    /* stage 0: prove the call mechanism works */
    if (stage == 0) {
        o[0] = 0xDEAD;
        return 0;
    }

    /* stage 1+: domain_get */
    void* domain = ((fn_domain_get)c->fn_domain_get)();
    if (!domain) return 1;
    o[0] = (uint64_t)domain;
    if (stage == 1) return 0;

    /* stage 2+: thread_attach */
    ((fn_thread_attach)c->fn_thread_attach)(domain);
    if (stage == 2) return 0;

    /* stage 3+: class resolution loop */
    size_t n = 0;
    void** asms = ((fn_get_assemblies)c->fn_domain_get_assemblies)(domain, &n);
    if (!asms || !n) return 2;
    if (n > 512) n = 512;

    void* klass = 0;
    for (size_t i = 0; i < n; i++) {
        void* img = ((fn_assembly_get_image)c->fn_assembly_get_image)(asms[i]);
        if (!img) continue;
        klass = ((fn_class_from_name)c->fn_class_from_name)(img, k_ns, k_name);
        if (klass) break;
    }
    if (!klass) return 2;
    o[0] = (uint64_t)klass;
    if (stage == 3) return 0;

    /* stage 4: full chain */
    void* type = ((fn_class_get_type)c->fn_class_get_type)(klass);
    if (!type) return 3;
    void* tobj = ((fn_type_get_object)c->fn_type_get_object)(type);
    if (!tobj) return 3;

    void* obj = ((fn_find_any)c->fn_find_any)(tobj);
    if (!obj) return 4;
    if (*(void**)obj != klass) return 5;

    void* game = *(void**)((char*)obj + 0x28);
    if (!game) return 6;
    void* gm = *(void**)((char*)game + 0xD8);
    if (!gm) return 6;
    void* bm = *(void**)((char*)gm + 0x10);
    if (!bm) return 7;
    void* wem = *(void**)((char*)bm + 0x518);
    if (!wem) return 8;
    void* dict = *(void**)((char*)wem + 0x18);
    if (!dict) return 8;

    o[0] = (uint64_t)obj;
    o[1] = (uint64_t)game;
    o[2] = (uint64_t)bm;
    o[3] = (uint64_t)wem;
    o[4] = (uint64_t)dict;
    o[5] = *(uint32_t*)((char*)dict + 0x20);

    void* cam = *(void**)((char*)bm + 0x358);
    o[6] = (uint64_t)cam;

    void* bem = *(void**)((char*)bm + 0x90);
    if (bem) {
        void* pe = *(void**)((char*)bem + 0xD0);
        if (pe)
            o[7] = *(uint64_t*)((char*)pe + 0x20);
    }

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
