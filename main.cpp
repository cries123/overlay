#include "overlay.h"
#include "stub.h"
#include "crypt.h"
#include <cstdio>
#include <cmath>
#include <io.h>
#include <fcntl.h>

static void init_console(const wchar_t* log_path = nullptr) {
    if (log_path) {
        FILE* fp = nullptr;
        _wfreopen_s(&fp, log_path, L"w", stdout);
        _wfreopen_s(&fp, log_path, L"a", stderr);
        setvbuf(stdout, nullptr, _IONBF, 0);
    } else {
        if (!AttachConsole(ATTACH_PARENT_PROCESS))
            AllocConsole();
        FILE* fp = nullptr;
        freopen_s(&fp, "CONOUT$", "w", stdout);
        freopen_s(&fp, "CONOUT$", "w", stderr);
        SetConsoleTitleW(WENC(L"Output"));
    }
}

static bool has_arg(const wchar_t* arg) {
    int argc; auto argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    for (int i = 1; i < argc; ++i)
        if (_wcsicmp(argv[i], arg) == 0) { LocalFree(argv); return true; }
    LocalFree(argv);
    return false;
}

static ptrdiff_t get_probe_rva() {
    int argc; auto argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    ptrdiff_t rva = -1;
    for (int i = 1; i < argc - 1; ++i)
        if (_wcsicmp(argv[i], L"--probe") == 0) {
            rva = (ptrdiff_t)wcstoull(argv[i + 1], nullptr, 16);
            break;
        }
    LocalFree(argv);
    return rva;
}

static uint32_t get_stage_arg() {
    int argc; auto argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    uint32_t stage = 4;
    for (int i = 1; i < argc - 1; ++i)
        if (_wcsicmp(argv[i], L"--stage") == 0) {
            stage = (uint32_t)wcstoul(argv[i + 1], nullptr, 10);
            if (stage > 4) stage = 4;
            break;
        }
    LocalFree(argv);
    return stage;
}

// ---- Settings ----

struct Settings {
    bool esp        = true;
    bool box        = true;
    bool names      = true;
    bool health     = true;
    bool snapline   = false;
    bool dead       = false;
    float max_dist  = 500.f;
    bool team_colors = true;
    int menu_key    = VK_INSERT;
};

static Settings g_cfg;
static wchar_t g_ini_path[MAX_PATH];

static void init_ini_path() {
    GetModuleFileNameW(nullptr, g_ini_path, MAX_PATH);
    wchar_t* dot = wcsrchr(g_ini_path, L'.');
    if (dot) wcscpy_s(dot, 5, L".ini");
}

static void load_settings() {
    auto gi = [](const wchar_t* key, int def) {
        return GetPrivateProfileIntW(WENC(L"Config"), key, def, g_ini_path);
    };
    g_cfg.esp        = gi(L"enabled", 1) != 0;
    g_cfg.box        = gi(L"box", 1) != 0;
    g_cfg.names      = gi(L"names", 1) != 0;
    g_cfg.health     = gi(L"health", 1) != 0;
    g_cfg.snapline   = gi(L"snapline", 0) != 0;
    g_cfg.dead       = gi(L"dead", 0) != 0;
    g_cfg.max_dist   = (float)gi(L"max_dist", 500);
    g_cfg.team_colors = gi(L"team_colors", 1) != 0;
    g_cfg.menu_key   = gi(L"menu_key", VK_INSERT);
}

static void save_settings() {
    auto wi = [](const wchar_t* key, int val) {
        wchar_t buf[16]; swprintf_s(buf, L"%d", val);
        WritePrivateProfileStringW(WENC(L"Config"), key, buf, g_ini_path);
    };
    wi(L"enabled",     g_cfg.esp);
    wi(L"box",         g_cfg.box);
    wi(L"names",       g_cfg.names);
    wi(L"health",      g_cfg.health);
    wi(L"snapline",    g_cfg.snapline);
    wi(L"dead",        g_cfg.dead);
    wi(L"max_dist",    (int)g_cfg.max_dist);
    wi(L"team_colors", g_cfg.team_colors);
    wi(L"menu_key",    g_cfg.menu_key);
}

static void draw_menu() {
    ImGui::SetNextWindowSize({280, 320}, ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowPos({100, 100}, ImGuiCond_FirstUseEver);
    if (ImGui::Begin(ENC("Settings"), nullptr, ImGuiWindowFlags_NoCollapse)) {
        ImGui::Checkbox("Enabled", &g_cfg.esp);
        ImGui::Separator();
        ImGui::Checkbox("Box", &g_cfg.box);
        ImGui::Checkbox("Names", &g_cfg.names);
        ImGui::Checkbox("Health Bar", &g_cfg.health);
        ImGui::Checkbox("Snaplines", &g_cfg.snapline);
        ImGui::Checkbox("Show Dead", &g_cfg.dead);
        ImGui::Checkbox("Team Colors", &g_cfg.team_colors);
        ImGui::Separator();
        ImGui::SliderFloat("Max Distance", &g_cfg.max_dist, 10.f, 2000.f, "%.0f m");
        ImGui::Separator();
        if (ImGui::Button("Save Settings"))
            save_settings();
        ImGui::SameLine();
        if (ImGui::Button("Load Settings"))
            load_settings();
    }
    ImGui::End();
}

// ---- Target / Offsets ----

static const auto& enc_target_proc() {
    static constexpr enc_detail::encrypted_wstring e(L"ROB RUN.exe");
    return e;
}
static const auto& enc_target_module() {
    static constexpr enc_detail::encrypted_wstring e(L"GameAssembly.dll");
    return e;
}
#define TARGET_PROC   (enc_detail::decrypted_wstring(enc_target_proc()).buf)
#define TARGET_MODULE (enc_detail::decrypted_wstring(enc_target_module()).buf)

// Static-field RVAs — discovered at runtime by scanning .data for class names
static ptrdiff_t RVA_WORLD_ENTITIES    = 0;
static ptrdiff_t RVA_BATTLE_CAMERA     = 0;
static ptrdiff_t RVA_BATTLE_CHAR_SELF  = 0;

// Phase 1 results (class pointers) + .data info for Phase 2 re-scans
static uintptr_t g_cls_wem = 0, g_cls_cam = 0, g_cls_char = 0;
static uintptr_t g_data_base_abs = 0;
static uint32_t  g_data_sz = 0;
static uintptr_t g_wem_live = 0;

constexpr ptrdiff_t OFF_BATTLE_CHARS       = 0x18;  // WorldEntitiesModel._battleCharacters

constexpr ptrdiff_t OFF_BC_TRANSFORM       = 0x58;
constexpr ptrdiff_t OFF_BC_IS_DEAD         = 0xF0;
constexpr ptrdiff_t OFF_BC_NICKNAME        = 0x1C0;
constexpr ptrdiff_t OFF_BC_PLAYER_BATTLE   = 0x260;
constexpr ptrdiff_t OFF_BC_DATA            = 0x40;

constexpr ptrdiff_t OFF_TRANSFORM_X        = 0x10;
constexpr ptrdiff_t OFF_TRANSFORM_Y        = 0x14;
constexpr ptrdiff_t OFF_TRANSFORM_Z        = 0x18;

constexpr ptrdiff_t OFF_DATA_PRIVATE       = 0x28;
constexpr ptrdiff_t OFF_PRIVATE_HEALTH     = 0x38;
constexpr ptrdiff_t OFF_HEALTH_HP          = 0x10;
constexpr ptrdiff_t OFF_HEALTH_MAX         = 0x20;

constexpr ptrdiff_t OFF_CAM_POS            = 0x10;
constexpr ptrdiff_t OFF_CAM_FORWARD        = 0x3C;
constexpr ptrdiff_t OFF_CAM_RIGHT          = 0x48;
constexpr ptrdiff_t OFF_CAM_UP             = 0x54;

struct Vec3 { float x, y, z; };
static float dot(Vec3 a, Vec3 b) { return a.x*b.x + a.y*b.y + a.z*b.z; }
static Vec3 sub(Vec3 a, Vec3 b) { return {a.x-b.x, a.y-b.y, a.z-b.z}; }
static float len(Vec3 v) { return sqrtf(v.x*v.x + v.y*v.y + v.z*v.z); }

static stub_ctx g_live{};
static bool g_live_valid = false;
static uint64_t g_unity_base = 0;
static uint32_t g_unity_size = 0;

static bool verify_rvas(uintptr_t ga_base, bool dbg) {
    struct { char name[40]; uint32_t expected; } checks[8];
    {
        auto fill = [](char* dst, const char* src) { while ((*dst++ = *src++)); };
        fill(checks[0].name, ENC("il2cpp_assembly_get_image"));   checks[0].expected = 0x006FDA80;
        fill(checks[1].name, ENC("il2cpp_class_from_name"));      checks[1].expected = 0x006FDAE0;
        fill(checks[2].name, ENC("il2cpp_class_get_type"));       checks[2].expected = 0x00635880;
        fill(checks[3].name, ENC("il2cpp_domain_assembly_open")); checks[3].expected = 0x006FDE10;
        fill(checks[4].name, ENC("il2cpp_domain_get"));           checks[4].expected = 0x006FDE20;
        fill(checks[5].name, ENC("il2cpp_thread_attach"));        checks[5].expected = 0x006FEB20;
        fill(checks[6].name, ENC("il2cpp_thread_detach"));        checks[6].expected = 0x006FEB40;
        fill(checks[7].name, ENC("il2cpp_type_get_object"));      checks[7].expected = 0x006FED30;
    }

    IMAGE_DOS_HEADER dos{};
    if (!read_mem(ga_base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE)
        return false;

    DWORD nt_sig = 0;
    if (!read_mem(ga_base + dos.e_lfanew, &nt_sig, 4) || nt_sig != IMAGE_NT_SIGNATURE)
        return false;

    uintptr_t opt_hdr = ga_base + dos.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER);
    IMAGE_DATA_DIRECTORY exp_dd{};
    if (!read_mem(opt_hdr + 112, &exp_dd, sizeof(exp_dd)) || !exp_dd.VirtualAddress)
        return false;

    IMAGE_EXPORT_DIRECTORY expd{};
    if (!read_mem(ga_base + exp_dd.VirtualAddress, &expd, sizeof(expd)))
        return false;
    if (!expd.NumberOfNames || expd.NumberOfNames > 200000) return false;

    DWORD num = expd.NumberOfNames;
    uintptr_t names_base = ga_base + expd.AddressOfNames;
    uintptr_t ords_base  = ga_base + expd.AddressOfNameOrdinals;
    uintptr_t funcs_base = ga_base + expd.AddressOfFunctions;

    bool all_ok = true;
    for (auto& chk : checks) {
        DWORD lo = 0, hi = num;
        bool found = false;
        while (lo < hi) {
            DWORD mid = lo + (hi - lo) / 2;
            DWORD name_rva = rpm<DWORD>(names_base + (uintptr_t)mid * 4);
            char buf[64] = {};
            read_mem(ga_base + name_rva, buf, sizeof(buf) - 1);
            int cmp = strcmp(buf, chk.name);
            if (cmp == 0) {
                WORD ord = rpm<WORD>(ords_base + (uintptr_t)mid * 2);
                DWORD func_rva = rpm<DWORD>(funcs_base + (uintptr_t)ord * 4);
                if (func_rva != chk.expected) {
                    printf("[!] RVA MISMATCH: %s = 0x%08X (expected 0x%08X)\n",
                           chk.name, func_rva, chk.expected);
                    all_ok = false;
                } else if (dbg) {
                    printf("[+] RVA OK: %s = 0x%08X\n", chk.name, func_rva);
                }
                found = true;
                break;
            }
            if (cmp < 0) lo = mid + 1;
            else hi = mid;
        }
        if (!found) {
            printf("[!] export not found: %s\n", chk.name);
            all_ok = false;
        }
    }
    if (dbg && all_ok) printf("[+] all 8 il2cpp RVAs verified OK\n");
    return all_ok;
}

static bool resolve_live_pointers(uintptr_t ga_base, bool dbg, uint32_t stage = 4) {
    stub_ctx ctx{};
    ctx.ga_base                = ga_base;
    ctx.fn_domain_get            = ga_base + 0x006FDE20;
    ctx.fn_thread_attach         = ga_base + 0x006FEB20;
    ctx.fn_thread_detach         = ga_base + 0x006FEB40;
    ctx.fn_domain_assembly_open  = ga_base + 0x006FDE10;
    ctx.fn_assembly_get_image    = ga_base + 0x006FDA80;
    ctx.fn_class_from_name       = ga_base + 0x006FDAE0;
    ctx.fn_class_get_type        = ga_base + 0x00635880;
    ctx.fn_type_get_object       = ga_base + 0x006FED30;
    ctx.fn_find_any              = ga_base + 0x062FB080;
    ctx.max_stage              = stage;

    if (!verify_rvas(ga_base, dbg)) {
        if (dbg) printf("[!] RVA verification failed — aborting stub call\n");
        return false;
    }

    if (stage >= 4) {
        uint8_t prol[8]{};
        bool prol_ok = read_mem(ga_base + 0x062FB080, prol, 8);
        if (dbg) {
            printf("[*] find_any prologue @ 0x062FB080:");
            if (prol_ok) for (int i = 0; i < 8; i++) printf(" %02X", prol[i]);
            else printf(" READ FAILED");
            printf("\n");
        }
        if (!prol_ok) return false;
        bool all_zero = true, all_cc = true;
        for (int i = 0; i < 8; i++) {
            if (prol[i] != 0x00) all_zero = false;
            if (prol[i] != 0xCC) all_cc = false;
        }
        bool valid = !all_zero && !all_cc
            && ((prol[0] == 0x55 && prol[1] == 0x48)
             || (prol[0] == 0x48 && (prol[1] == 0x89 || prol[1] == 0x8B || prol[1] == 0x83))
             || (prol[0] == 0x40 && prol[1] >= 0x50 && prol[1] <= 0x57)
             || (prol[0] == 0x4C && prol[1] == 0x89)
             || (prol[0] == 0x41 && prol[1] >= 0x50 && prol[1] <= 0x57));
        if (!valid) {
            if (dbg) printf("[!] find_any prologue implausible — aborting (return 12)\n");
            return false;
        }
        if (dbg) printf("[+] find_any prologue OK\n");
    }

    const void* blob = nullptr;
    size_t blob_size = 0;
    if (!find_stub_section(&blob, &blob_size) || blob_size < 0x200) {
        if (dbg) printf("[!] STUB section missing or too small (%zu)\n", blob_size);
        return false;
    }
    uint32_t entry_off = (uint32_t)((const char*)&stub_entry - (const char*)blob);
    if (entry_off >= blob_size) {
        if (dbg) printf("[!] stub_entry outside STUB section (off=%u, size=%zu)\n",
                        entry_off, blob_size);
        return false;
    }
    if (dbg) printf("[*] exec_stub stage=%u blob=%zu entry_off=%u\n",
                    stage, blob_size, entry_off);
    if (!exec_stub(blob, (ULONG)blob_size, entry_off, &ctx, sizeof(ctx))) {
        if (dbg) printf("[!] exec_stub IOCTL failed\n");
        return false;
    }
    if (dbg) {
        printf("[+] stage %u result (stub_rc=%u):\n", stage, ctx.stub_rc);
        for (int i = 0; i < 8; i++)
            printf("    out[%d] = %016llX\n", i, ctx.out[i]);
    }
    if (ctx.stub_rc != 0) {
        if (dbg) printf("[!] stub returned error %u\n", ctx.stub_rc);
        return false;
    }
    if (!ctx.out[0]) {
        if (dbg) printf("[!] stub returned nothing in out[0]\n");
        return false;
    }
    if (stage == 4) {
        g_live = ctx;
        g_live_valid = true;
    }
    return true;
}

// --- GOM chain resolver (pure external reads) ---

static bool PL(uint64_t v) { return v >= 0x10000ULL && v < 0x00007FFFFFFFFFFFULL; }

static bool ascii_at(uint64_t addr, char* out, int maxlen) {
    if (!PL(addr)) return false;
    memset(out, 0, maxlen);
    if (!read_mem((uintptr_t)addr, out, maxlen - 1)) return false;
    for (int i = 0; i < maxlen - 1 && out[i]; i++)
        if ((unsigned char)out[i] < 0x20 || (unsigned char)out[i] > 0x7E)
            { out[i] = 0; break; }
    return out[0] != 0;
}

static bool il2cpp_string_read(uint64_t str, char* out, int maxlen) {
    if (!PL(str)) return false;
    memset(out, 0, maxlen);
    int32_t len = rpm<int32_t>((uintptr_t)(str + 0x10));
    if (len <= 0 || len >= maxlen) return false;
    uint16_t buf[128] = {};
    int to_read = len < 127 ? len : 127;
    if (!read_mem((uintptr_t)(str + 0x14), buf, to_read * 2)) return false;
    for (int i = 0; i < to_read; i++) {
        if (buf[i] == 0) break;
        if (buf[i] > 127) { out[0] = 0; return false; }
        out[i] = (char)buf[i];
    }
    return out[0] != 0;
}

static bool obj_name(uint64_t obj, unsigned off, char* out, int maxlen) {
    if (!PL(obj)) return false;
    uint64_t ptr = rpm<uint64_t>((uintptr_t)(obj + off));
    if (!PL(ptr)) return false;
    if (ascii_at(ptr, out, maxlen) && strlen(out) >= 2) return true;
    if (il2cpp_string_read(ptr, out, maxlen) && strlen(out) >= 2) return true;
    return false;
}

static bool u_is(uint64_t obj, const char* expected) {
    if (!PL(obj)) return false;
    uint64_t klass = rpm<uint64_t>((uintptr_t)obj);
    if (!PL(klass)) return false;
    uint64_t name_ptr = rpm<uint64_t>((uintptr_t)(klass + 0x10));
    char name[64] = {};
    if (!ascii_at(name_ptr, name, sizeof(name))) return false;
    if (strcmp(name, expected) == 0) return true;
    const char* dot = strrchr(expected, '.');
    if (dot && strcmp(name, dot + 1) == 0) return true;
    return false;
}

// GOM list check: structural only, no name required.
// Returns: 2 = has ≥2 distinct valid nodes, 1 = empty circular (node==end, node!=0), 0 = invalid
static int gom_list_score(uint64_t gom, unsigned off) {
    uint64_t node = rpm<uint64_t>((uintptr_t)(gom + off));
    uint64_t end  = rpm<uint64_t>((uintptr_t)(gom + off - 8));
    if (!PL(node) || !PL(end)) return 0;
    if (node == end) return 1;
    uint64_t diff = (node > end) ? (node - end) : (end - node);
    if (diff > 0x100000) return 0;
    uint64_t obj = rpm<uint64_t>((uintptr_t)(node + 0x10));
    if (!PL(obj)) return 0;
    uint64_t next = rpm<uint64_t>((uintptr_t)(node + 8));
    if (!PL(next)) return 0;
    if (next == node) return 1;
    return 2;
}

static bool gom_lists_ok(uint64_t gom) {
    int s08 = gom_list_score(gom, 0x08);
    int s18 = gom_list_score(gom, 0x18);
    int s28 = gom_list_score(gom, 0x28);
    int populated = (s08 >= 2) + (s18 >= 2) + (s28 >= 2);
    int valid     = (s08 >= 1) + (s18 >= 1) + (s28 >= 1);
    return populated >= 1 && valid >= 2;
}

static bool gom_lists_ok_dbg(uint64_t gom, bool log) {
    int s08 = gom_list_score(gom, 0x08);
    int s18 = gom_list_score(gom, 0x18);
    int s28 = gom_list_score(gom, 0x28);
    int populated = (s08 >= 2) + (s18 >= 2) + (s28 >= 2);
    int valid     = (s08 >= 1) + (s18 >= 1) + (s28 >= 1);
    bool ok = populated >= 1 && valid >= 2;
    if (log) {
        printf("[gom] candidate 0x%llX: +08=%d +18=%d +28=%d pop=%d val=%d %s\n",
            (unsigned long long)gom, s08, s18, s28, populated, valid, ok ? "PASS" : "FAIL");
        if (!ok) {
            for (unsigned off : {0x08u, 0x18u, 0x28u}) {
                uint64_t nd = rpm<uint64_t>((uintptr_t)(gom + off));
                uint64_t en = rpm<uint64_t>((uintptr_t)(gom + off - 8));
                printf("  +0x%02X node=0x%llX end=0x%llX\n",
                    off, (unsigned long long)nd, (unsigned long long)en);
            }
        }
    }
    return ok;
}

static uint64_t find_gom_dynamic(uint64_t module, bool dbg) {
    uint8_t dos[0x40];
    if (!read_mem((uintptr_t)module, dos, sizeof(dos))) return 0;
    int32_t e = 0;
    memcpy(&e, dos + 0x3C, 4);
    if (e <= 0 || e > 0x1000) return 0;
    uint16_t nsec = 0, opt = 0;
    read_mem((uintptr_t)(module + e + 6), &nsec, 2);
    read_mem((uintptr_t)(module + e + 0x14), &opt, 2);
    uint64_t sec = module + e + 24 + opt;
    for (int i = 0; i < nsec && i < 96; ++i) {
        uint8_t sh[40];
        if (!read_mem((uintptr_t)(sec + (uint64_t)i * 40), sh, sizeof(sh))) break;
        uint32_t vsize = 0, vaddr = 0, chars = 0;
        memcpy(&vsize, sh + 8, 4);
        memcpy(&vaddr, sh + 12, 4);
        memcpy(&chars, sh + 36, 4);
        if (!(chars & 0x80000000u)) continue;
        if (vsize == 0 || vsize > 0x2000000u) continue;
        if (vsize > 0x800000u) vsize = 0x800000u;
        if (dbg) printf("[gom] scanning section %d  vaddr=0x%X  vsize=0x%X\n", i, vaddr, vsize);
        int probes = 0;
        for (uint64_t off = 0; off + 0x40 <= vsize; off += 8) {
            uint64_t addr = module + vaddr + off;
            if (++probes > 262144) goto next_section;
            bool log_this = dbg && probes <= 16;
            if (log_this ? gom_lists_ok_dbg(addr, true) : gom_lists_ok(addr)) {
                if (dbg) printf("[gom] found dynamic GOM at section+0x%llX = 0x%llX (probe %d)\n",
                    (unsigned long long)off, (unsigned long long)addr, probes);
                return addr;
            }
        }
        next_section:
        if (dbg) printf("[gom] section %d: %d probes tested\n", i, probes);
    }
    if (dbg) printf("[gom] dynamic scan: no GOM found\n");
    return 0;
}

static uint64_t entry_component(uint64_t object) {
    uint64_t array = rpm<uint64_t>((uintptr_t)(object + 0x20));
    int count = rpm<int32_t>((uintptr_t)(object + 0x30));
    if (!PL(array) || count < 1 || count > 256) return 0;
    for (int i = 0; i < count; ++i) {
        uint64_t native = rpm<uint64_t>((uintptr_t)(array + (uint64_t)i * 0x10 + 8));
        if (!PL(native)) continue;
        uint64_t handle = rpm<uint64_t>((uintptr_t)(native + 0x18)) & ~7ULL;
        uint64_t managed = PL(handle) ? rpm<uint64_t>((uintptr_t)handle) : 0;
        if (u_is(managed, ENC("UnityEntry"))) return managed;
        managed = rpm<uint64_t>((uintptr_t)(native + 0x28));
        if (u_is(managed, ENC("UnityEntry"))) return managed;
    }
    return 0;
}

struct gom_roots {
    uint64_t world;
    uint64_t battle;
    uint64_t battle_model;
    uint64_t camera;
};

static uint64_t g_gom_dump_last = 0;

static bool entry_roots_gom(uint64_t gom, gom_roots* roots, bool dbg) {
    memset(roots, 0, sizeof(*roots));

    if (dbg && gom != g_gom_dump_last) {
        g_gom_dump_last = gom;
        printf("[gom] struct dump @ 0x%llX:\n", (unsigned long long)gom);
        for (int i = 0; i <= 0x40; i += 8)
            printf("  +0x%02X = 0x%llX\n", i,
                (unsigned long long)rpm<uint64_t>((uintptr_t)(gom + i)));

        const unsigned dump_lists[] = { 0x08, 0x18, 0x28 };
        for (int dl = 0; dl < 3; ++dl) {
            unsigned off = dump_lists[dl];
            uint64_t nd = rpm<uint64_t>((uintptr_t)(gom + off));
            uint64_t en = rpm<uint64_t>((uintptr_t)(gom + off - 8));
            printf("[gom] list +0x%02X: node=0x%llX  end=0x%llX  eq=%d\n",
                off, (unsigned long long)nd, (unsigned long long)en, nd == en ? 1 : 0);
            for (int j = 0; j < 4 && PL(nd) && nd != en; ++j) {
                uint64_t obj = rpm<uint64_t>((uintptr_t)(nd + 0x10));
                printf("  [%d] node=0x%llX  obj=0x%llX\n",
                    j, (unsigned long long)nd, (unsigned long long)obj);
                if (PL(obj)) {
                    for (unsigned np = 0x30; np <= 0x80; np += 8) {
                        char nm[64] = {};
                        if (obj_name(obj, np, nm, sizeof(nm)))
                            printf("    obj+0x%02X -> \"%s\"\n", np, nm);
                    }
                }
                uint64_t nx = rpm<uint64_t>((uintptr_t)(nd + 8));
                if (!PL(nx) || nx == nd) break;
                nd = nx;
            }
        }
        fflush(stdout);
    }

    const unsigned lists[] = { 0x18, 0x28, 0x08 };
    for (unsigned l = 0; l < 3; ++l) {
        uint64_t node = rpm<uint64_t>((uintptr_t)(gom + lists[l]));
        uint64_t end  = rpm<uint64_t>((uintptr_t)(gom + lists[l] - 8));
        for (int n = 0; PL(node) && node != end && n < 64; ++n) {
            uint64_t object = rpm<uint64_t>((uintptr_t)(node + 0x10));
            char name[64] = {};
            bool name_match = false;
            if (PL(object)) {
                for (unsigned noff = 0x30; noff <= 0x80; noff += 8) {
                    if (obj_name(object, noff, name, sizeof(name)) && strcmp(name, ENC("UnityEntry")) == 0) {
                        name_match = true;
                        break;
                    }
                }
            }
            if (name_match) {
                if (dbg) printf("[gom] found UnityEntry GameObject @ 0x%llX\n", (unsigned long long)object);
                uint64_t entry = entry_component(object);
                if (!PL(entry)) { if (dbg) printf("[gom] entry_component failed, trying next\n"); goto next_node; }
                if (dbg) printf("[gom] managed UnityEntry @ 0x%llX\n", (unsigned long long)entry);

                {
                    uint64_t game = rpm<uint64_t>((uintptr_t)(entry + 0x28));
                    if (!u_is(game, ENC("Game"))) { if (dbg) printf("[gom] _game u_is failed\n"); goto next_node; }

                    uint64_t model = rpm<uint64_t>((uintptr_t)(game + 0xD8));
                    if (!u_is(model, ENC("GameModel"))) { if (dbg) printf("[gom] GameModel u_is failed\n"); goto next_node; }

                    uint64_t bm = rpm<uint64_t>((uintptr_t)(model + 0x10));
                    if (!u_is(bm, ENC("BattleModel"))) { if (dbg) printf("[gom] BattleModel u_is failed\n"); goto next_node; }

                    uint64_t battle = rpm<uint64_t>((uintptr_t)(bm + 0x90));
                    if (!u_is(battle, ENC("BattleEntitiesModel"))) { if (dbg) printf("[gom] BattleEntitiesModel u_is failed\n"); goto next_node; }

                    uint64_t world = rpm<uint64_t>((uintptr_t)(battle + 0x60));
                    if (!u_is(world, ENC("WorldEntitiesModel"))) { if (dbg) printf("[gom] WorldEntitiesModel u_is failed\n"); goto next_node; }

                    roots->world = world;
                    roots->battle = battle;
                    roots->battle_model = bm;

                    uint64_t camera = rpm<uint64_t>((uintptr_t)(bm + 0x358));
                    if (PL(camera)) roots->camera = camera;

                    if (dbg) {
                        printf("[gom] chain complete:\n");
                        printf("  entry    = 0x%llX\n", (unsigned long long)entry);
                        printf("  game     = 0x%llX\n", (unsigned long long)game);
                        printf("  model    = 0x%llX\n", (unsigned long long)model);
                        printf("  bm       = 0x%llX\n", (unsigned long long)bm);
                        printf("  battle   = 0x%llX\n", (unsigned long long)battle);
                        printf("  world    = 0x%llX\n", (unsigned long long)world);
                        printf("  camera   = 0x%llX\n", (unsigned long long)camera);
                    }
                    return true;
                }
            }
            next_node:
            {
                uint64_t next = rpm<uint64_t>((uintptr_t)(node + 8));
                if (next == node) break;
                node = next;
            }
        }
    }
    if (dbg) printf("[gom] UnityEntry not found in any GOM list\n");
    return false;
}

constexpr uint64_t GOM_RVA_HINT = 0x2230768;

static bool resolve_gom(uint64_t unity_base, uint32_t unity_size, bool dbg) {
    if (dbg) printf("\n=== GOM RESOLVE ===\n");

    for (int attempt = 0; attempt < 25; ++attempt) {
        if (attempt > 0) {
            if (dbg) printf("[gom] retry %d/25...\n", attempt);
            Sleep(1000);
        }

        uint64_t gom = 0;
        if (unity_size > GOM_RVA_HINT + 8) {
            uint64_t fixed_raw = rpm<uint64_t>((uintptr_t)(unity_base + GOM_RVA_HINT));
            if (dbg && attempt == 0)
                printf("[gom] fixed RVA raw: *(0x%llX) = 0x%llX  PL=%d\n",
                    (unsigned long long)(unity_base + GOM_RVA_HINT),
                    (unsigned long long)fixed_raw, PL(fixed_raw) ? 1 : 0);
            if (PL(fixed_raw) && gom_lists_ok(fixed_raw)) {
                gom = fixed_raw;
                if (dbg) printf("[gom] fixed RVA 0x%llX -> GOM 0x%llX (valid)\n",
                    (unsigned long long)GOM_RVA_HINT, (unsigned long long)gom);
            }
        }
        if (!gom) {
            if (dbg) printf("[gom] fixed RVA miss, running dynamic scan...\n");
            gom = find_gom_dynamic(unity_base, dbg);
        }
        if (!gom) {
            if (dbg) printf("[gom] no GOM found this attempt\n");
            continue;
        }

        gom_roots roots{};
        if (entry_roots_gom(gom, &roots, dbg)) {
            g_live.out[3] = roots.world;
            g_live.out[6] = roots.camera;
            g_live_valid = true;
            if (dbg) printf("[gom] resolve OK — wem=0x%llX cam=0x%llX\n",
                (unsigned long long)roots.world, (unsigned long long)roots.camera);
            printf("===\n\n");
            return true;
        }
    }

    if (dbg) printf("[gom] resolve FAILED after 25 attempts\n===\n\n");
    return false;
}

int WINAPI wWinMain(HINSTANCE hinst, HINSTANCE, LPWSTR, int) {
    bool debug   = has_arg(L"--debug");
    bool use_drv = has_arg(L"--driver");

    init_ini_path();
    load_settings();

    if (debug) {
        int argc; auto argv = CommandLineToArgvW(GetCommandLineW(), &argc);
        const wchar_t* log_path = nullptr;
        for (int i = 1; i < argc - 1; ++i)
            if (_wcsicmp(argv[i], L"--log") == 0) { log_path = argv[i + 1]; break; }
        init_console(log_path);
        LocalFree(argv);
    }

    if (debug) {
        HANDLE tok = nullptr;
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
        TOKEN_ELEVATION elev{};
        DWORD sz = sizeof(elev);
        GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &sz);
        printf("[*] elevated=%d\n", elev.TokenIsElevated);

        TOKEN_MANDATORY_LABEL* tml = nullptr;
        GetTokenInformation(tok, TokenIntegrityLevel, nullptr, 0, &sz);
        tml = (TOKEN_MANDATORY_LABEL*)malloc(sz);
        GetTokenInformation(tok, TokenIntegrityLevel, tml, sz, &sz);
        DWORD il = *GetSidSubAuthority(tml->Label.Sid,
            *GetSidSubAuthorityCount(tml->Label.Sid) - 1);
        printf("[*] integrity level=0x%lX (%s)\n", il,
            il >= 0x4000 ? "system" : il >= 0x3000 ? "high" : il >= 0x2000 ? "medium" : "low");
        free(tml);
        CloseHandle(tok);
        printf("[*] mode=%s  menu_key=0x%X\n", use_drv ? "driver" : "rpm", g_cfg.menu_key);
    }

    // --- driver mode ---
    if (use_drv) {
        g_device = CreateFileW(DRIVER_PATH, GENERIC_READ | GENERIC_WRITE,
            0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (g_device == INVALID_HANDLE_VALUE) {
            DWORD err = GetLastError();
            if (debug) printf("[!] driver device open failed err=%lu\n", err);
            MessageBoxW(nullptr, WENC(L"Driver not loaded"), WENC(L"Error"), MB_OK);
            return 1;
        }
        if (debug) printf("[+] driver device opened\n");
        try { g_pid = pid_by_name(TARGET_PROC); }
        catch (const std::exception& e) {
            if (debug) printf("[!] %s\n", e.what());
            MessageBoxW(nullptr, WENC(L"Game not found"), WENC(L"Error"), MB_OK);
            CloseHandle(g_device); g_device = nullptr;
            return 1;
        }
        if (debug) printf("[+] target pid=%lu\n", g_pid);

        PROCESS_BASIC_INFORMATION pbi{};
        HANDLE qh = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, g_pid);
        if (qh) {
            NtQueryInformationProcess(qh, ProcessBasicInformation, &pbi, sizeof(pbi), nullptr);
            CloseHandle(qh);
        }
        if (pbi.PebBaseAddress) {
            uint8_t byte = 0;
            bool ok = read_mem((uintptr_t)pbi.PebBaseAddress, &byte, 1);
            if (debug) printf("[*] driver RPM test PEB(0x%p): ok=%d\n",
                (void*)pbi.PebBaseAddress, ok);
            if (!ok) {
                if (debug) printf("[!] driver read failed\n");
                CloseHandle(g_device); g_device = nullptr;
                return 1;
            }
        }
    }

    // --- RPM mode ---
    if (!use_drv) {
        if (debug) printf("[*] attaching to %ls\n", TARGET_PROC);
        try { g_proc = attach(TARGET_PROC, g_pid); }
        catch (const std::exception& e) {
            if (debug) printf("[!] attach failed: %s\n", e.what());
            MessageBoxW(nullptr, WENC(L"Could not attach"), WENC(L"Error"), MB_OK);
            return 1;
        }
        if (debug) printf("[+] attached pid=%lu\n", g_pid);
    }

    // --- module resolution ---
    HANDLE query_handle = use_drv
        ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, g_pid)
        : g_proc;

    if (debug) {
        printf("[*] enumerating modules via PEB walk...\n");
        enumerate_peb_modules(query_handle);
    }

    Module mod;
    try { mod = module_from_peb(query_handle, TARGET_MODULE); }
    catch (const std::exception& e) {
        if (debug) printf("[!] %s\n", e.what());
        return 1;
    }
    if (use_drv && query_handle) CloseHandle(query_handle);
    if (debug) printf("[+] module base=0x%llX  size=0x%X\n",
        (unsigned long long)mod.base, (unsigned)mod.size);

    // --- chain probe mode ---
    if (has_arg(L"--chain")) {
        uintptr_t ga = mod.base;
        printf("=== CHAIN PROBE ===\n");
        printf("ga=%016llX  mod_size=0x%X\n\n",
            (unsigned long long)ga, (unsigned)mod.size);

        auto read_cstr = [&](uintptr_t addr, char* out, int maxlen) -> bool {
            memset(out, 0, maxlen);
            if (addr < 0x10000 || addr > 0x7FFFFFFFFFFF) return false;
            char buf[128]{};
            if (!read_mem(addr, buf, 127)) return false;
            for (int i = 0; i < maxlen - 1 && i < 127; ++i) {
                if (buf[i] == 0) break;
                if (buf[i] < 0x20 || buf[i] > 0x7E) { out[0] = 0; return false; }
                out[i] = buf[i];
            }
            return out[0] != 0;
        };

        // resolve name from klass or vtable
        // in IL2CPP, obj+0x00 may be vtable (in module) or klass (on heap)
        // vtable+0x00 → klass; klass+0x10 → name_ptr → ASCII
        auto resolve_name = [&](uintptr_t first_qw, char* out, int maxlen) {
            memset(out, 0, maxlen);
            if (!first_qw || first_qw < 0x10000 || first_qw > 0x7FFFFFFFFFFF) return;
            // try direct: first_qw+0x10 → name_ptr
            uintptr_t np = rpm<uintptr_t>(first_qw + 0x10);
            if (read_cstr(np, out, maxlen)) return;
            // try vtable: first_qw+0x00 → klass → klass+0x10 → name
            uintptr_t klass = rpm<uintptr_t>(first_qw);
            if (klass > 0x10000 && klass < 0x7FFFFFFFFFFF) {
                np = rpm<uintptr_t>(klass + 0x10);
                if (read_cstr(np, out, maxlen)) return;
            }
            // try klass+0x08, klass+0x18 (version compat)
            for (int off : {0x08, 0x18, 0x48}) {
                np = rpm<uintptr_t>(first_qw + off);
                if (read_cstr(np, out, maxlen)) return;
                if (klass) {
                    np = rpm<uintptr_t>(klass + off);
                    if (read_cstr(np, out, maxlen)) return;
                }
            }
        };

        // Step 1: dump self object structure
        {
            constexpr ptrdiff_t SELF_RVA = 0x8196748;
            uintptr_t self_ptr = rpm<uintptr_t>(ga + SELF_RVA);
            printf("[1] self rva=0x%llX  ptr=%016llX\n",
                (unsigned long long)SELF_RVA, (unsigned long long)self_ptr);
            if (!self_ptr) { printf("[!] null self\n"); goto chain_done; }

            // dump first 8 qwords of self
            printf("    raw self object:\n");
            for (int i = 0; i < 8; ++i) {
                uintptr_t v = rpm<uintptr_t>(self_ptr + i * 8);
                printf("    +0x%02X = %016llX", i * 8, (unsigned long long)v);
                if (i == 0) printf("  (klass/vtable)");
                if (i == 1) printf("  (monitor)");
                printf("\n");
            }

            uintptr_t first_qw = rpm<uintptr_t>(self_ptr);
            char sname[128]{};
            resolve_name(first_qw, sname, 128);
            printf("    resolved name=\"%s\"\n", sname);

            // dump raw qwords at klass/vtable pointer
            printf("\n    raw klass/vtable at %016llX:\n", (unsigned long long)first_qw);
            if (first_qw > 0x10000 && first_qw < 0x7FFFFFFFFFFF) {
                for (int i = 0; i < 12; ++i) {
                    uintptr_t v = rpm<uintptr_t>(first_qw + i * 8);
                    printf("    +0x%02X = %016llX", i * 8, (unsigned long long)v);
                    // annotate heap ptrs
                    if (v > 0x10000 && v < 0x7FFFFFFFFFFF) {
                        char s[128]{};
                        read_cstr(v, s, 128);
                        if (s[0]) printf("  -> \"%s\"", s);
                    }
                    printf("\n");
                }
            }

            // Step 2: check key offsets from dump
            printf("\n[2] BattleCharacterModel field checks:\n");
            struct { ptrdiff_t off; const char* name; } fields[] = {
                {0x10, "PrivateModel"}, {0x38, "Id (int32)"},
                {0x40, "Data"}, {0x58, "ITransformModel"},
                {0x60, "ReplicatedTransform"}, {0xF0, "IsDead"},
                {0x1C0, "Nickname/IPrimitiveModel"}, {0x260, "PlayerBattleModel"},
            };
            for (auto& f : fields) {
                uintptr_t v = rpm<uintptr_t>(self_ptr + f.off);
                printf("    +0x%03llX %-24s = %016llX",
                    (long long)f.off, f.name, (unsigned long long)v);
                if (f.off == 0x38) {
                    printf("  (as int32: %d)", (int32_t)(v & 0xFFFFFFFF));
                } else if (v > 0x10000 && v < 0x7FFFFFFFFFFF) {
                    char n[128]{};
                    resolve_name(rpm<uintptr_t>(v), n, 128);
                    if (n[0]) printf("  cls=\"%s\"", n);
                }
                printf("\n");
            }

            // Step 3: read transform to validate
            uintptr_t tf = rpm<uintptr_t>(self_ptr + 0x58);
            if (tf) {
                float x = rpm<float>(tf + 0x10);
                float y = rpm<float>(tf + 0x14);
                float z = rpm<float>(tf + 0x18);
                printf("\n[3] transform=%016llX  pos=(%.2f, %.2f, %.2f)\n",
                    (unsigned long long)tf, x, y, z);
            }

            // Step 4: read camera
            constexpr ptrdiff_t CAM_RVA = 0x81CB420;
            uintptr_t cam = rpm<uintptr_t>(ga + CAM_RVA);
            if (cam) {
                float cx = rpm<float>(cam + 0x10);
                float cy = rpm<float>(cam + 0x14);
                float cz = rpm<float>(cam + 0x18);
                printf("[4] camera=%016llX  pos=(%.2f, %.2f, %.2f)\n",
                    (unsigned long long)cam, cx, cy, cz);
            }

            // Step 5: nickname via IPrimitiveModel<string>
            auto heap_ok = [](uintptr_t p) { return p > 0x10000 && p < 0x7FFFFFFFFFFF; };
            uintptr_t prim = rpm<uintptr_t>(self_ptr + 0x1C0);
            printf("\n[5] +0x1C0 (PrimitiveModel) = %016llX\n", (unsigned long long)prim);
            if (prim && heap_ok(prim)) {
                printf("    raw PrimitiveModel qwords:\n");
                for (int i = 0; i < 6; ++i) {
                    uintptr_t v = rpm<uintptr_t>(prim + i * 8);
                    printf("    +0x%02X = %016llX\n", i * 8, (unsigned long long)v);
                }

                // 2-hop: PrimitiveModel+off → Il2CppString directly
                printf("    --- 2-hop tests ---\n");
                for (int off : {0x10, 0x18, 0x20}) {
                    uintptr_t sp = rpm<uintptr_t>(prim + off);
                    if (sp && heap_ok(sp)) {
                        int32_t slen = rpm<int32_t>(sp + 0x10);
                        if (slen > 0 && slen < 64) {
                            wchar_t wbuf[64]{};
                            read_mem(sp + 0x14, wbuf, slen * 2);
                            char nbuf[128]{};
                            WideCharToMultiByte(CP_UTF8, 0, wbuf, slen, nbuf, 127, nullptr, nullptr);
                            printf("    2hop prim+0x%02X -> %016llX  len=%d  str=\"%s\"\n",
                                off, (unsigned long long)sp, slen, nbuf);
                        } else {
                            printf("    2hop prim+0x%02X -> %016llX  len=%d  (bad len)\n",
                                off, (unsigned long long)sp, slen);
                        }
                    }
                }

                // 3-hop: PrimitiveModel+0x10 → _data, _data+off → Il2CppString
                uintptr_t data = rpm<uintptr_t>(prim + 0x10);
                printf("    --- 3-hop tests (data=%016llX) ---\n", (unsigned long long)data);
                if (data && heap_ok(data)) {
                    printf("    raw _data qwords:\n");
                    for (int i = 0; i < 6; ++i) {
                        uintptr_t v = rpm<uintptr_t>(data + i * 8);
                        printf("      +0x%02X = %016llX\n", i * 8, (unsigned long long)v);
                    }
                    for (int off : {0x10, 0x18, 0x20}) {
                        uintptr_t sp = rpm<uintptr_t>(data + off);
                        if (sp && heap_ok(sp)) {
                            int32_t slen = rpm<int32_t>(sp + 0x10);
                            if (slen > 0 && slen < 64) {
                                wchar_t wbuf[64]{};
                                read_mem(sp + 0x14, wbuf, slen * 2);
                                char nbuf[128]{};
                                WideCharToMultiByte(CP_UTF8, 0, wbuf, slen, nbuf, 127, nullptr, nullptr);
                                printf("    3hop data+0x%02X -> %016llX  len=%d  str=\"%s\"\n",
                                    off, (unsigned long long)sp, slen, nbuf);
                            } else {
                                printf("    3hop data+0x%02X -> %016llX  len=%d  (bad len)\n",
                                    off, (unsigned long long)sp, slen);
                            }
                        }
                    }
                }
            }
        }

    chain_done:
        printf("=== END CHAIN ===\n");
        fflush(stdout);
        if (g_device) { CloseHandle(g_device); g_device = nullptr; }
        return 0;
    }

    // --- probe mode ---
    ptrdiff_t probe_rva = get_probe_rva();
    if (probe_rva >= 0) {
        uintptr_t ga = mod.base;
        // script.json uses imageBase 0x180000000, convert
        if (probe_rva >= 0x80000000LL)
            probe_rva -= 0x80000000LL;
        printf("=== PROBE rva=0x%llX  ga=0x%llX  mod_size=0x%X ===\n",
            (unsigned long long)probe_rva, (unsigned long long)ga,
            (unsigned)mod.size);
        if ((uint64_t)probe_rva >= mod.size) {
            printf("[!] rva 0x%llX >= module size 0x%X, aborting\n",
                (unsigned long long)probe_rva, (unsigned)mod.size);
            fflush(stdout);
            if (g_device) { CloseHandle(g_device); g_device = nullptr; }
            return 1;
        }

        uint8_t raw[8]{};
        bool ok = read_mem(ga + probe_rva, raw, 8);
        uint64_t ti = 0;
        if (ok) memcpy(&ti, raw, 8);
        printf("*(ga+rva) = %016llX  bytes=%d  ok=%d\n",
            (unsigned long long)ti, ok ? 8 : 0, ok);

        if (ti && ok) {
            int offsets[] = {0x08, 0x10, 0x18};
            for (int off : offsets) {
                uint8_t pbuf[8]{};
                bool rok = read_mem(ti + off, pbuf, 8);
                uint64_t ptr = 0;
                if (rok) memcpy(&ptr, pbuf, 8);

                char str[65]{};
                int slen = 0;
                if (ptr > 0x10000 && ptr < 0x7FFFFFFFFFFF) {
                    uint8_t sbuf[64]{};
                    bool sok = read_mem(ptr, sbuf, 64);
                    if (sok) {
                        for (int c = 0; c < 64; ++c) {
                            if (sbuf[c] == 0) break;
                            if (sbuf[c] < 0x20 || sbuf[c] > 0x7E) {
                                str[0] = 0; slen = 0; break;
                            }
                            str[c] = (char)sbuf[c];
                            slen = c + 1;
                        }
                    }
                }
                printf("+0x%02X  ptr=%016llX  str=\"%s\"  len=%d\n",
                    off, (unsigned long long)ptr, str, slen);
            }
        }

        printf("=== END PROBE ===\n");
        fflush(stdout);
        if (g_device) { CloseHandle(g_device); g_device = nullptr; }
        return 0;
    }

    // --- Static RVA validator ---
    uintptr_t base = mod.base;
    uintptr_t mod_end = base + mod.size;
    auto plausible = [](uintptr_t p) {
        return p > 0x10000 && p < 0x7FFFFFFFFFFF && (p & 0x3) == 0;
    };
    auto validate_static = [&](const char* name, ptrdiff_t rva) -> bool {
        uintptr_t ptr = rpm<uintptr_t>(base + rva);
        if (!plausible(ptr)) {
            printf("  %-24s RVA=0x%08llX  val=%016llX  BAD (not a pointer)\n",
                name, (unsigned long long)rva, (unsigned long long)ptr);
            return false;
        }
        uint64_t cls = rpm<uint64_t>(ptr);
        bool in_mod = cls >= base && cls < mod_end;
        printf("  %-24s RVA=0x%08llX  val=%016llX  cls=%016llX  %s\n",
            name, (unsigned long long)rva, (unsigned long long)ptr,
            (unsigned long long)cls, in_mod ? "GOOD" : "BAD (cls out of module)");
        return in_mod;
    };

    // --- runtime class-name scanner: discover static-field RVAs from .data ---
    bool rva_entities_ok = false, rva_camera_ok = false, rva_self_ok = false;
    ptrdiff_t resolved_entities_rva = 0;
    {
        printf("\n=== RUNTIME RVA SCANNER ===\n");
        printf("[i] module: %016llX..%016llX\n",
            (unsigned long long)base, (unsigned long long)mod_end);

        IMAGE_DOS_HEADER dos{};
        read_mem(base, &dos, sizeof(dos));
        IMAGE_NT_HEADERS64 nt{};
        read_mem(base + dos.e_lfanew, &nt, sizeof(nt));
        uintptr_t sec_tbl = base + dos.e_lfanew + sizeof(IMAGE_NT_HEADERS64);
        uintptr_t data_base = 0;
        uint32_t  data_sz  = 0;
        for (WORD s = 0; s < nt.FileHeader.NumberOfSections; ++s) {
            IMAGE_SECTION_HEADER sh{};
            read_mem(sec_tbl + s * sizeof(sh), &sh, sizeof(sh));
            if (memcmp(sh.Name, ".data", 5) == 0) {
                data_base = sh.VirtualAddress;
                data_sz   = sh.Misc.VirtualSize;
                break;
            }
        }
        if (!data_base) {
            printf("[!] .data section not found\n");
        } else {
            printf("[+] .data RVA=0x%llX  size=0x%X\n",
                (unsigned long long)data_base, data_sz);

            // Phase 1: find TypeInfo slots → class pointers
            char tn0[32], tn1[32], tn2[32];
            {
                auto fill = [](char* dst, const char* src) { while ((*dst++ = *src++)); };
                fill(tn0, ENC("WorldEntitiesModel"));
                fill(tn1, ENC("BattleCameraModel"));
                fill(tn2, ENC("BattleCharacterModel"));
            }
            const char* target_names[] = { tn0, tn1, tn2 };
            uintptr_t target_cls[3] = {};
            constexpr int NTARGETS = 3;

            constexpr size_t CHUNK = 1 << 20;
            auto* cbuf = (uint8_t*)malloc(CHUNK);
            int found_cls = 0;

            printf("[phase1] scanning for class TypeInfo...\n");
            for (size_t off = 0; off < data_sz && found_cls < NTARGETS; off += CHUNK) {
                size_t rsz = data_sz - off;
                if (rsz > CHUNK) rsz = CHUNK;
                if (!read_mem(base + data_base + off, cbuf, rsz)) continue;

                for (size_t k = 0; k + 8 <= rsz; k += 8) {
                    uintptr_t v = 0;
                    memcpy(&v, cbuf + k, 8);
                    if (!PL(v) || (v & 7)) continue;

                    uintptr_t np = rpm<uintptr_t>(v + 0x10);
                    if (!PL(np)) continue;
                    char cn[64] = {};
                    if (!ascii_at(np, cn, sizeof(cn)) || strlen(cn) < 4) continue;

                    for (int t = 0; t < NTARGETS; t++) {
                        if (target_cls[t]) continue;
                        if (strcmp(cn, target_names[t]) != 0) continue;
                        target_cls[t] = v;
                        printf("[+] %s  TypeInfo=.data+0x%llX  cls=0x%llX\n",
                            target_names[t],
                            (unsigned long long)(data_base + off + k),
                            (unsigned long long)v);
                        found_cls++;
                    }
                }
            }
            printf("[phase1] found %d/%d classes\n", found_cls, NTARGETS);

            // store globally for frame-loop Phase 2 re-scans
            g_cls_wem  = target_cls[0];
            g_cls_cam  = target_cls[1];
            g_cls_char = target_cls[2];
            g_data_base_abs = base + data_base;
            g_data_sz = data_sz;

            // verify: re-read each class name to confirm (not Enum`1)
            for (int t = 0; t < NTARGETS; t++) {
                if (!target_cls[t]) continue;
                uintptr_t np = rpm<uintptr_t>(target_cls[t] + 0x10);
                char vn[64] = {};
                ascii_at(np, vn, sizeof(vn));
                bool match = strcmp(vn, target_names[t]) == 0;
                printf("[verify] %s cls=0x%llX name=\"%s\" %s\n",
                    target_names[t], (unsigned long long)target_cls[t],
                    vn, match ? "OK" : "MISMATCH");
                if (!match) target_cls[t] = 0;
            }

            // Phase 2: scan for instance slots (heap ptrs whose klass matches)
            auto run_phase2 = [&]() -> int {
                int found_inst = 0;
                uintptr_t cls_arr[] = { g_cls_wem, g_cls_cam, g_cls_char };
                ptrdiff_t* rva_arr[] = { &RVA_WORLD_ENTITIES, &RVA_BATTLE_CAMERA, &RVA_BATTLE_CHAR_SELF };
                bool* ok_arr[] = { &rva_entities_ok, &rva_camera_ok, &rva_self_ok };
                for (size_t off = 0; off < data_sz; off += CHUNK) {
                    size_t rsz = data_sz - off;
                    if (rsz > CHUNK) rsz = CHUNK;
                    if (!read_mem(base + data_base + off, cbuf, rsz)) continue;
                    for (size_t k = 0; k + 8 <= rsz; k += 8) {
                        uintptr_t v = 0;
                        memcpy(&v, cbuf + k, 8);
                        if (!PL(v) || (v & 7)) continue;
                        if (v >= base && v < mod_end) continue;
                        uintptr_t obj_cls = rpm<uintptr_t>(v);
                        for (int t = 0; t < NTARGETS; t++) {
                            if (!cls_arr[t] || *ok_arr[t]) continue;
                            if (obj_cls != cls_arr[t]) continue;
                            ptrdiff_t rva = (ptrdiff_t)(data_base + off + k);
                            *rva_arr[t] = rva;
                            *ok_arr[t] = true;
                            printf("[+] %s  SF_RVA=0x%08llX  obj=0x%llX\n",
                                target_names[t], (unsigned long long)rva, (unsigned long long)v);
                            found_inst++;
                        }
                    }
                }
                return found_inst;
            };

            printf("[phase2] scanning for instance slots...\n");
            int found_inst = run_phase2();
            free(cbuf);

            if (rva_entities_ok) resolved_entities_rva = RVA_WORLD_ENTITIES;
            printf("[scan] found %d/%d classes, %d/%d instances\n",
                found_cls, NTARGETS, found_inst, NTARGETS);
        }
        printf("===\n\n");
        fflush(stdout);
    }

    if (!rva_entities_ok)
        printf("[!] entity draw disabled — no valid WorldEntitiesModel RVA\n");

    // --- heap instance scanner (VirtualQueryEx + 4KB page scan) ---
    if (g_cls_wem && !g_wem_live) {
        printf("\n=== HEAP INSTANCE SCAN ===\n");

        HANDLE qh_scan = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, g_pid);
        if (!qh_scan) qh_scan = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, g_pid);

        constexpr size_t PAGE = 4096;
        auto* hbuf = (uint8_t*)malloc(PAGE);
        uint64_t wem_found = 0;
        uint64_t cam_found = 0;
        int chars_found = 0;
        uint64_t bytes_scanned = 0;
        DWORD t0 = GetTickCount();

        MEMORY_BASIC_INFORMATION mbi{};
        uintptr_t addr = 0x10000;
        while (addr < 0x7FFFFFFFFFFF && !wem_found) {
            if (!VirtualQueryEx(qh_scan, (LPCVOID)addr, &mbi, sizeof(mbi)))
                break;
            uintptr_t region_end = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;

            // skip non-committed, non-private, guard pages
            if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE ||
                (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
                addr = region_end;
                continue;
            }

            // scan this committed region page by page
            for (uintptr_t pg = (uintptr_t)mbi.BaseAddress; pg < region_end && !wem_found; pg += PAGE) {
                if (!read_mem(pg, hbuf, PAGE)) continue;
                bytes_scanned += PAGE;
                for (size_t i = 0; i + 8 <= PAGE; i += 8) {
                    uint64_t v = 0;
                    memcpy(&v, hbuf + i, 8);

                    if (v == g_cls_wem && !wem_found) {
                        uint64_t obj = pg + i;
                        uint64_t dict = rpm<uint64_t>((uintptr_t)(obj + 0x18));
                        if (PL(dict)) {
                            int32_t cnt = rpm<int32_t>((uintptr_t)(dict + 0x20));
                            if (cnt >= 0 && cnt <= 512) {
                                wem_found = obj;
                                printf("[heap] WEM @ 0x%llX  dict=0x%llX  count=%d  (%.1fs, %.0f MB scanned)\n",
                                    (unsigned long long)obj, (unsigned long long)dict, cnt,
                                    (GetTickCount() - t0) / 1000.0, bytes_scanned / 1048576.0);
                            }
                        }
                    }
                    if (v == g_cls_cam && !cam_found) {
                        uint64_t obj = pg + i;
                        float px = rpm<float>((uintptr_t)(obj + 0x10));
                        float py = rpm<float>((uintptr_t)(obj + 0x14));
                        float pz = rpm<float>((uintptr_t)(obj + 0x18));
                        float mag = sqrtf(px*px + py*py + pz*pz);
                        if (mag > 0.5f) {
                            cam_found = obj;
                            printf("[heap] CAM @ 0x%llX  pos=(%.1f,%.1f,%.1f)  (%.1fs)\n",
                                (unsigned long long)obj, px, py, pz,
                                (GetTickCount() - t0) / 1000.0);
                        }
                    }
                    if (v == g_cls_char) chars_found++;
                }
            }
            addr = region_end;
        }
        free(hbuf);
        if (qh_scan) CloseHandle(qh_scan);

        DWORD elapsed = GetTickCount() - t0;
        printf("[heap] done in %.1fs (%.0f MB): wem=%s cam=%s chars=%d\n",
            elapsed / 1000.0, bytes_scanned / 1048576.0,
            wem_found ? "FOUND" : "none",
            cam_found ? "FOUND" : "none",
            chars_found);

        if (wem_found) {
            g_wem_live = (uintptr_t)wem_found;
            g_live_valid = true;
            if (cam_found) g_live.out[6] = cam_found;
        }
        printf("===\n\n");
        fflush(stdout);
    }

    // --- GOM chain resolver (pure external reads, no injection) ---
    bool use_gom = has_arg(L"--gom");
    if (use_gom) {
        HANDLE qh2 = use_drv
            ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, g_pid)
            : g_proc;
        Module unity_mod{};
        try { unity_mod = module_from_peb(qh2, WENC(L"UnityPlayer.dll")); }
        catch (...) {}
        if (use_drv && qh2) CloseHandle(qh2);

        if (unity_mod.base) {
            g_unity_base = (uint64_t)unity_mod.base;
            g_unity_size = (uint32_t)unity_mod.size;
            if (debug) printf("[+] UnityPlayer.dll base=0x%llX  size=0x%X\n",
                (unsigned long long)g_unity_base, g_unity_size);
        } else {
            if (debug) printf("[!] UnityPlayer.dll not found\n");
        }

        // --- Static class-pointer chain probe ---
        if (debug) {
            printf("\n=== STATIC CHAIN PROBE ===\n");
            constexpr uint64_t RVA_GAME_TI = 0x81EE150;
            uint64_t game_klass = rpm<uint64_t>((uintptr_t)(base + RVA_GAME_TI));
            printf("[static] *(ga+0x81EE150) = 0x%llX\n", (unsigned long long)game_klass);
            if (PL(game_klass)) {
                char cname[64] = {};
                uint64_t np = rpm<uint64_t>((uintptr_t)(game_klass + 0x10));
                ascii_at(np, cname, sizeof(cname));
                printf("[static] klass name = \"%s\"\n", cname);

                uint64_t sf_b8 = rpm<uint64_t>((uintptr_t)(game_klass + 0xB8));
                uint64_t sf_c8 = rpm<uint64_t>((uintptr_t)(game_klass + 0xC8));
                printf("[static] *(klass+0xB8) = 0x%llX  PL=%d\n",
                    (unsigned long long)sf_b8, PL(sf_b8) ? 1 : 0);
                printf("[static] *(klass+0xC8) = 0x%llX  PL=%d\n",
                    (unsigned long long)sf_c8, PL(sf_c8) ? 1 : 0);

                for (uint64_t sf : {sf_b8, sf_c8}) {
                    if (!PL(sf)) continue;
                    printf("[static] probing static fields @ 0x%llX:\n", (unsigned long long)sf);
                    for (int i = 0; i < 8; i++) {
                        uint64_t val = rpm<uint64_t>((uintptr_t)(sf + i * 8));
                        printf("  +0x%02X = 0x%llX", i * 8, (unsigned long long)val);
                        if (PL(val) && u_is(val, ENC("Game")))
                            printf("  <-- Game instance!");
                        printf("\n");
                    }
                }

                // Try chain from both offsets 0xD8 and 0xE0 for GameModel
                for (uint64_t sf : {sf_b8, sf_c8}) {
                    if (!PL(sf)) continue;
                    for (int i = 0; i < 8; i++) {
                        uint64_t game = rpm<uint64_t>((uintptr_t)(sf + i * 8));
                        if (!PL(game) || !u_is(game, ENC("Game"))) continue;
                        printf("[static] Game instance @ 0x%llX (statics+0x%X)\n",
                            (unsigned long long)game, i * 8);
                        for (unsigned gm_off : {0xD8u, 0xE0u}) {
                            uint64_t gm = rpm<uint64_t>((uintptr_t)(game + gm_off));
                            if (PL(gm) && u_is(gm, ENC("GameModel"))) {
                                printf("[static] GameModel @ +0x%X = 0x%llX\n", gm_off, (unsigned long long)gm);
                                uint64_t bm = rpm<uint64_t>((uintptr_t)(gm + 0x10));
                                if (PL(bm) && u_is(bm, ENC("BattleModel"))) {
                                    printf("[static] BattleModel @ 0x%llX\n", (unsigned long long)bm);
                                    uint64_t wem = rpm<uint64_t>((uintptr_t)(bm + 0x518));
                                    printf("[static] WEM(+0x518) @ 0x%llX  u_is=%d\n",
                                        (unsigned long long)wem,
                                        PL(wem) && u_is(wem, ENC("WorldEntitiesModel")) ? 1 : 0);
                                    uint64_t cam = rpm<uint64_t>((uintptr_t)(bm + 0x358));
                                    printf("[static] Camera(+0x358) @ 0x%llX\n", (unsigned long long)cam);
                                }
                            }
                        }
                    }
                }
            }
            printf("===\n\n");
            fflush(stdout);
        }

        // GOM resolve (fallback)
        if (!g_live_valid && g_unity_base)
            resolve_gom(g_unity_base, g_unity_size, debug);
    }

    // (self+camera probe moved to render loop)

    // --- stub-based live pointer resolution (driver mode, skip if --gom/--self) ---
    bool use_self = has_arg(L"--self");
    uint32_t bisect_stage = get_stage_arg();
    if (use_drv && !use_gom && !use_self) {
        if (debug) printf("\n=== STUB RESOLVE (stage %u) ===\n", bisect_stage);
        if (debug) printf("[*] base source: %ls @ 0x%llX\n",
                          TARGET_MODULE, (unsigned long long)base);
        if (resolve_live_pointers(base, debug, bisect_stage)) {
            if (debug) printf("[+] stub resolve OK\n");
        } else {
            if (debug) printf("[!] stub resolve FAILED — using RVA fallback\n");
        }
        if (debug) { printf("===\n\n"); fflush(stdout); }
    }

    // --- find target window ---
    HWND target_wnd = nullptr;
    {
        struct Find { DWORD pid; HWND wnd; };
        Find f{ g_pid, nullptr };
        EnumWindows([](HWND h, LPARAM lp) -> BOOL {
            auto& ff = *reinterpret_cast<Find*>(lp);
            DWORD p; GetWindowThreadProcessId(h, &p);
            if (p == ff.pid && !GetWindow(h, GW_OWNER) && IsWindowVisible(h))
                { ff.wnd = h; return FALSE; }
            return TRUE;
        }, (LPARAM)&f);
        target_wnd = f.wnd;
    }

    if (!target_wnd) {
        if (debug) printf("[!] target window not found\n");
        MessageBoxW(nullptr, WENC(L"Target window not found"), WENC(L"Error"), MB_OK);
        return 1;
    }
    if (debug) printf("[+] target hwnd=0x%p\n", (void*)target_wnd);

    Overlay ov;
    ov.init(target_wnd, hinst);
    if (debug) printf("[+] init done\n");

    bool key_was_down = false;
    int frame_num = 0;
    while (!(GetAsyncKeyState(VK_END) & 0x8000)) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) goto done;
            DispatchMessageW(&msg);
        }
        if (!IsWindow(target_wnd)) break;

        // Configurable menu key toggle
        bool key_down = (GetAsyncKeyState(g_cfg.menu_key) & 0x8000) != 0;
        if (key_down && !key_was_down) {
            ov.toggle_menu();
            if (debug) printf("[*] menu %s\n", ov.menu_open ? "opened" : "closed");
        }
        key_was_down = key_down;

        ov.sync_position();
        RECT rc; GetClientRect(target_wnd, &rc);
        float sw = (float)rc.right, sh = (float)rc.bottom;
        if (sw < 1 || sh < 1) { Sleep(16); continue; }

        // Read-only gate: walk chain, validate every hop before drawing
        bool chain_valid = false;
        uintptr_t ent_model = 0, dict = 0, entries_arr = 0;
        int32_t dict_count = 0;

        if (g_live_valid) {
            ent_model = (uintptr_t)g_live.out[3];
            if (ent_model && plausible(ent_model)) {
                dict = rpm<uintptr_t>(ent_model + OFF_BATTLE_CHARS);
                if (dict && plausible(dict)) {
                    entries_arr = rpm<uintptr_t>(dict + 0x18);
                    dict_count  = rpm<int32_t>(dict + 0x20);
                    if (entries_arr && plausible(entries_arr) &&
                        dict_count > 0 && dict_count <= 512)
                        chain_valid = true;
                    else
                        dict_count = 0;
                }
            }
        } else if (rva_entities_ok) {
            ent_model = rpm<uintptr_t>(base + resolved_entities_rva);
            if (ent_model && plausible(ent_model)) {
                dict = rpm<uintptr_t>(ent_model + OFF_BATTLE_CHARS);
                if (dict && plausible(dict)) {
                    entries_arr = rpm<uintptr_t>(dict + 0x18);
                    dict_count  = rpm<int32_t>(dict + 0x20);
                    if (entries_arr && plausible(entries_arr) &&
                        dict_count > 0 && dict_count <= 512)
                        chain_valid = true;
                    else
                        dict_count = 0;
                }
            }
        }

        // Re-resolve if gate fails repeatedly (battle ended / scene change)
        {
            static int gate_fail_count = 0;
            if (!chain_valid && g_live_valid) {
                if (++gate_fail_count >= 300) {
                    gate_fail_count = 0;
                    if (use_gom && g_unity_base)
                        resolve_gom(g_unity_base, g_unity_size, debug);
                    else if (use_drv)
                        resolve_live_pointers(base, debug);
                }
            } else {
                gate_fail_count = 0;
            }
        }

        // Read camera
        uintptr_t cam = 0;
        if (g_live_valid)
            cam = (uintptr_t)g_live.out[6];
        else if (rva_camera_ok)
            cam = rpm<uintptr_t>(base + RVA_BATTLE_CAMERA);
        Vec3 cam_pos{}, cam_fwd{}, cam_right{}, cam_up{};
        if (cam) {
            cam_pos   = rpm<Vec3>(cam + OFF_CAM_POS);
            cam_fwd   = rpm<Vec3>(cam + OFF_CAM_FORWARD);
            cam_right = rpm<Vec3>(cam + OFF_CAM_RIGHT);
            cam_up    = rpm<Vec3>(cam + OFF_CAM_UP);
        }
        float fov_y = 60.f * 3.14159265f / 180.f;
        float half_w = sw * 0.5f;
        float half_h = sh * 0.5f;
        float tan_half_fov = tanf(fov_y * 0.5f);

        ov.begin_frame();
        auto* dl = ImGui::GetWindowDrawList();

        // Watermark — always drawn
        char status[128];
        snprintf(status, sizeof(status), "chars=%d | %s%s",
            dict_count, ov.menu_open ? "MENU" : "RUN",
            chain_valid ? "" : " | STALE");
        dl->AddText({10, 10}, IM_COL32(0, 255, 0, 255), status);

        // Menu — only when open
        if (ov.menu_open)
            draw_menu();

        // ESP — gated on chain validation
        if (g_cfg.esp && chain_valid && cam && dict_count > 0) {
            for (int32_t i = 0; i < dict_count; ++i) {
                uintptr_t entry = entries_arr + 0x20 + (uintptr_t)i * 0x18;
                int32_t hash = rpm<int32_t>(entry);
                if (hash < 0) continue;
                uintptr_t bc = rpm<uintptr_t>(entry + 0x10);
                if (!bc || !plausible(bc)) continue;

                bool is_dead = rpm<uint8_t>(bc + OFF_BC_IS_DEAD) != 0;
                if (is_dead && !g_cfg.dead) continue;

                uintptr_t tf = rpm<uintptr_t>(bc + OFF_BC_TRANSFORM);
                if (!tf) continue;

                Vec3 pos;
                pos.x = rpm<float>(tf + OFF_TRANSFORM_X);
                pos.y = rpm<float>(tf + OFF_TRANSFORM_Y);
                pos.z = rpm<float>(tf + OFF_TRANSFORM_Z);

                Vec3 d = sub(pos, cam_pos);
                float z = dot(d, cam_fwd);
                if (z < 0.01f) continue;

                float dist = len(d);
                if (dist > g_cfg.max_dist) continue;

                float x = dot(d, cam_right);
                float y = dot(d, cam_up);
                float sx = half_w + (x / z) * half_w / tan_half_fov;
                float sy = half_h - (y / z) * half_h / tan_half_fov;

                bool is_player = rpm<uintptr_t>(bc + OFF_BC_PLAYER_BATTLE) != 0;
                ImU32 color = is_dead ? IM_COL32(128, 128, 128, 200)
                    : is_player && g_cfg.team_colors ? IM_COL32(255, 50, 50, 255)
                    : IM_COL32(255, 200, 50, 255);

                float box_h = (200.f / z) * (half_h / tan_half_fov);
                float box_w = box_h * 0.4f;

                if (g_cfg.box) {
                    dl->AddRect(
                        {sx - box_w * 0.5f, sy - box_h},
                        {sx + box_w * 0.5f, sy},
                        color, 0.f, 0, 1.5f);
                }

                if (g_cfg.snapline) {
                    dl->AddLine({half_w, sh}, {sx, sy}, color, 1.f);
                }

                float text_y = sy - box_h - 2.f;

                if (g_cfg.names) {
                    uintptr_t prim = rpm<uintptr_t>(bc + OFF_BC_NICKNAME);
                    if (prim && plausible(prim)) {
                        uintptr_t str = rpm<uintptr_t>(prim + 0x10);
                        if (str && plausible(str)) {
                            int32_t nl = rpm<int32_t>(str + 0x10);
                            if (nl > 0 && nl < 64) {
                                char name_utf8[128]{};
                                wchar_t name_w[64]{};
                                read_mem(str + 0x14, name_w, nl * 2);
                                WideCharToMultiByte(CP_UTF8, 0, name_w, nl, name_utf8, 127, nullptr, nullptr);
                                dl->AddText({sx - box_w * 0.5f, text_y}, color, name_utf8);
                                text_y -= 14.f;
                            }
                        }
                    }
                }

                if (g_cfg.health) {
                    uintptr_t data = rpm<uintptr_t>(bc + OFF_BC_DATA);
                    if (data) {
                        uintptr_t priv = rpm<uintptr_t>(data + OFF_DATA_PRIVATE);
                        if (priv) {
                            uintptr_t hm = rpm<uintptr_t>(priv + OFF_PRIVATE_HEALTH);
                            if (hm) {
                                float hp  = rpm<float>(hm + OFF_HEALTH_HP);
                                float max = rpm<float>(hm + OFF_HEALTH_MAX);
                                if (max > 0.f) {
                                    float frac = hp / max;
                                    if (frac < 0.f) frac = 0.f;
                                    if (frac > 1.f) frac = 1.f;
                                    float bar_w = box_w;
                                    float bar_h = 3.f;
                                    float bx = sx - bar_w * 0.5f;
                                    float by = sy + 2.f;
                                    dl->AddRectFilled({bx, by}, {bx + bar_w, by + bar_h},
                                        IM_COL32(0, 0, 0, 180));
                                    ImU32 hp_col = frac > 0.5f ? IM_COL32(0, 255, 0, 255)
                                        : frac > 0.25f ? IM_COL32(255, 200, 0, 255)
                                        : IM_COL32(255, 0, 0, 255);
                                    dl->AddRectFilled({bx, by}, {bx + bar_w * frac, by + bar_h}, hp_col);
                                }
                            }
                        }
                    }
                }

                if (debug && frame_num == 0 && i < 3) {
                    printf("[ent] [%d] sx=%.0f sy=%.0f dist=%.0f dead=%d player=%d\n",
                        i, sx, sy, dist, is_dead, is_player);
                }
            }
        }

        // --- Phase 2 re-scan: discover instance slots periodically ---
        if (use_self && g_cls_wem && !rva_entities_ok && frame_num > 0 && frame_num % 300 == 0) {
            constexpr size_t CHUNK2 = 1 << 20;
            auto* buf2 = (uint8_t*)malloc(CHUNK2);
            if (buf2 && g_data_base_abs && g_data_sz) {
                uintptr_t cls_arr[] = { g_cls_wem, g_cls_cam, g_cls_char };
                ptrdiff_t* rva_arr[] = { &RVA_WORLD_ENTITIES, &RVA_BATTLE_CAMERA, &RVA_BATTLE_CHAR_SELF };
                bool* ok_arr[] = { &rva_entities_ok, &rva_camera_ok, &rva_self_ok };
                const char* names[] = { "WorldEntitiesModel", "BattleCameraModel", "BattleCharacterModel" };
                int found2 = 0;
                for (size_t off = 0; off < g_data_sz; off += CHUNK2) {
                    size_t rsz = g_data_sz - off;
                    if (rsz > CHUNK2) rsz = CHUNK2;
                    if (!read_mem(g_data_base_abs + off, buf2, rsz)) continue;
                    for (size_t k = 0; k + 8 <= rsz; k += 8) {
                        uintptr_t v = 0;
                        memcpy(&v, buf2 + k, 8);
                        if (!PL(v) || (v & 7)) continue;
                        if (v >= base && v < mod_end) continue;
                        uintptr_t obj_cls = rpm<uintptr_t>(v);
                        for (int t = 0; t < 3; t++) {
                            if (!cls_arr[t] || *ok_arr[t]) continue;
                            if (obj_cls != cls_arr[t]) continue;
                            ptrdiff_t rva = (ptrdiff_t)((g_data_base_abs - base) + off + k);
                            *rva_arr[t] = rva;
                            *ok_arr[t] = true;
                            printf("[phase2] f=%d %s SF_RVA=0x%08llX obj=0x%llX\n",
                                frame_num, names[t], (unsigned long long)rva, (unsigned long long)v);
                            found2++;
                        }
                    }
                }
                if (found2 > 0) {
                    resolved_entities_rva = RVA_WORLD_ENTITIES;
                    printf("[phase2] found %d instances!\n", found2);
                } else if (debug) {
                    printf("[phase2] f=%d re-scan: 0 instances (not in battle?)\n", frame_num);
                }
            }
            free(buf2);
        }

        // --- live self+camera probe (every 60 frames, field-truth offsets) ---
        if (use_self && debug && frame_num % 60 == 0) {
            uintptr_t sp_static = RVA_BATTLE_CHAR_SELF ? rpm<uintptr_t>(base + RVA_BATTLE_CHAR_SELF) : 0;
            uintptr_t cp = RVA_BATTLE_CAMERA ? rpm<uintptr_t>(base + RVA_BATTLE_CAMERA) : 0;

            // --- reverse-chain: camera → BattleModel → WEM → dict (once) ---
            static uintptr_t g_battle_model = 0;
            if (!g_battle_model && cp && plausible(cp) && frame_num % 300 == 0) {
                printf("[chain] searching for BattleModel via camera 0x%llX...\n",
                    (unsigned long long)cp);
                IMAGE_DOS_HEADER dos2{};
                read_mem(base, &dos2, sizeof(dos2));
                IMAGE_NT_HEADERS64 nt2{};
                read_mem(base + dos2.e_lfanew, &nt2, sizeof(nt2));
                uintptr_t sec2 = base + dos2.e_lfanew + sizeof(IMAGE_NT_HEADERS64);
                for (WORD s = 0; s < nt2.FileHeader.NumberOfSections && !g_battle_model; ++s) {
                    IMAGE_SECTION_HEADER sh2{};
                    read_mem(sec2 + s * sizeof(sh2), &sh2, sizeof(sh2));
                    if (memcmp(sh2.Name, ".data", 5) != 0) continue;
                    uintptr_t dbase = base + sh2.VirtualAddress;
                    uint32_t dsz = sh2.Misc.VirtualSize;
                    constexpr size_t CHUNK = 1 << 20;
                    auto* cbuf = (uint8_t*)malloc(CHUNK);
                    for (size_t off = 0; off < dsz && !g_battle_model; off += CHUNK) {
                        size_t rsz = dsz - off;
                        if (rsz > CHUNK) rsz = CHUNK;
                        if (!read_mem(dbase + off, cbuf, rsz)) continue;
                        for (size_t k = 0; k + 8 <= rsz; k += 8) {
                            uintptr_t v = 0;
                            memcpy(&v, cbuf + k, 8);
                            if (!v || v < 0x10000 || v > 0x7FFFFFFFFFFF) continue;
                            uintptr_t check = rpm<uintptr_t>(v + 0x358);
                            if (check == cp) {
                                g_battle_model = v;
                                printf("[chain] BattleModel = 0x%llX (found at .data+0x%llX)\n",
                                    (unsigned long long)v, (unsigned long long)(off + k));
                                uintptr_t bem = rpm<uintptr_t>(v + 0x90);
                                if (bem && plausible(bem)) {
                                    uintptr_t wem = rpm<uintptr_t>(bem + 0x60);
                                    if (wem && plausible(wem)) {
                                        g_wem_live = wem;
                                        printf("[chain] BEM=0x%llX  WEM=0x%llX\n",
                                            (unsigned long long)bem, (unsigned long long)wem);
                                    }
                                }
                                break;
                            }
                        }
                    }
                    free(cbuf);
                }
                if (!g_battle_model) printf("[chain] BattleModel not found\n");
                fflush(stdout);
            }

            // --- walk _battleCharacters dict from live WEM ---
            if (g_wem_live && frame_num % 60 == 0) {
                uintptr_t wem_check = rpm<uintptr_t>(g_wem_live);
                if (!wem_check || !plausible(wem_check)) {
                    g_wem_live = 0; g_battle_model = 0;
                    if (frame_num % 300 == 0)
                        printf("[dict] WEM stale, will re-scan\n");
                }
            }
            if (g_wem_live && frame_num % 60 == 0) {
                uintptr_t dict = rpm<uintptr_t>(g_wem_live + 0x18);
                int32_t count = 0;
                uintptr_t entries = 0;
                int matched_id = -1;
                if (dict && plausible(dict)) {
                    entries = rpm<uintptr_t>(dict + 0x18);
                    count = rpm<int32_t>(dict + 0x20);
                }
                if (entries && plausible(entries) && count > 0 && count <= 512) {
                    for (int i = 0; i < count && i < 64; i++) {
                        uintptr_t entry = entries + 0x20 + (uintptr_t)i * 24;
                        uintptr_t bc = rpm<uintptr_t>(entry + 0x10);
                        if (!bc || !plausible(bc)) continue;
                        int32_t eid = rpm<int32_t>(bc + 0x38);
                        uintptr_t t = rpm<uintptr_t>(bc + 0x58);
                        float px = 0, py = 0, pz = 0;
                        if (t && plausible(t) && !(t & 7)) {
                            px = rpm<float>((uintptr_t)(t + 0x10));
                            py = rpm<float>((uintptr_t)(t + 0x14));
                            pz = rpm<float>((uintptr_t)(t + 0x18));
                        }
                        if (matched_id < 0 && eid > 0 && eid < 100000)
                            matched_id = eid;
                        if (frame_num % 300 == 0 || (px != 0 || py != 0 || pz != 0)) {
                            printf("[ent] f=%d [%d] id=%d pos=(%+.1f,%+.1f,%+.1f) bc=0x%llX t=0x%llX\n",
                                frame_num, i, eid, px, py, pz,
                                (unsigned long long)bc, (unsigned long long)t);
                        }
                    }
                } else if (count == 0 && frame_num % 300 == 0) {
                    printf("[dict] count=0 (not in battle yet)\n");
                }

                // camera inline
                float cx = rpm<float>(cp + 0x10);
                float cy = rpm<float>(cp + 0x14);
                float cz = rpm<float>(cp + 0x18);
                float fx = rpm<float>(cp + 0x3C);
                float fy = rpm<float>(cp + 0x40);
                float fz = rpm<float>(cp + 0x44);
                printf("[probe] f=%d  dict=%d  matched=%d  cam=(%+.1f,%+.1f,%+.1f) fwd=(%+.2f,%+.2f,%+.2f)\n",
                    frame_num, count, matched_id, cx, cy, cz, fx, fy, fz);
                fflush(stdout);
            } else if (frame_num % 300 == 0) {
                // static fallback diagnostic
                printf("[probe] f=%d  static_self=0x%llX  cam=0x%llX  bm=0x%llX  wem=0x%llX\n",
                    frame_num, (unsigned long long)sp_static, (unsigned long long)cp,
                    (unsigned long long)g_battle_model, (unsigned long long)g_wem_live);

                if (sp_static && plausible(sp_static)) {
                    uint64_t t = rpm<uint64_t>((uintptr_t)(sp_static + 0x58));
                    uint32_t raw38 = rpm<uint32_t>((uintptr_t)(sp_static + 0x38));
                    uint8_t tbytes[12] = {};
                    if (PL(t)) read_mem((uintptr_t)(t + 0x10), tbytes, 12);
                    float* tf = (float*)tbytes;
                    printf("[static] +0x38=0x%08X  t(+0x58)=0x%llX  t.xyz=(%+.4f,%+.4f,%+.4f)\n",
                        raw38, (unsigned long long)t, tf[0], tf[1], tf[2]);
                }
                fflush(stdout);
            }
        }

        if (debug && frame_num % 300 == 0) {
            printf("[*] frame %d  gate=%d  chars=%d  wem=0x%llX  dict=0x%llX  cam=0x%llX\n",
                frame_num, chain_valid, dict_count,
                (unsigned long long)ent_model, (unsigned long long)dict,
                (unsigned long long)cam);
            if (chain_valid && dict_count > 0) {
                uintptr_t e0 = entries_arr + 0x20;
                uintptr_t bc0 = rpm<uintptr_t>(e0 + 0x10);
                if (bc0 && plausible(bc0)) {
                    uintptr_t tf = rpm<uintptr_t>(bc0 + OFF_BC_TRANSFORM);
                    if (tf) {
                        float px = rpm<float>(tf + OFF_TRANSFORM_X);
                        float py = rpm<float>(tf + OFF_TRANSFORM_Y);
                        float pz = rpm<float>(tf + OFF_TRANSFORM_Z);
                        printf("[gate] ent[0]=(%.1f, %.1f, %.1f)\n", px, py, pz);
                    }
                }
            }
            fflush(stdout);
        }

        ov.end_frame();
        frame_num++;
        Sleep(1);
    }

done:
    save_settings();
    if (debug) printf("[*] exiting\n");
    ov.shutdown();
    if (g_proc)   CloseHandle(g_proc);
    if (g_device) CloseHandle(g_device);
    return 0;
}
