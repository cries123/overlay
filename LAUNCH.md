# Overlay Launch Guide

## Prerequisites

### 1. Disable HVCI and VBS

Open an **elevated PowerShell** and run:

```powershell
bcdedit /set hypervisorlaunchtype off
```

Then reboot. Verify after reboot:

```powershell
# Should say "off" or "The element was not found"
bcdedit /enum | findstr hypervisorlaunchtype
```

You can also check via **Windows Security > Device Security > Core isolation details** — Memory integrity should be **Off**.

### 2. Get kdmapper

kdmapper maps unsigned drivers via a vulnerable signed driver (Intel iqvw64e.sys).

1. Download from: `https://github.com/TheCruZ/kdmapper/releases`
2. Place `kdmapper.exe` somewhere accessible (e.g. `C:\Tools\kdmapper.exe`)

> kdmapper requires HVCI off and will fail silently if VBS is active.

### 3. Disable Vulnerable Driver Blocklist

The blocklist can prevent kdmapper's Intel driver from loading:

```powershell
reg add "HKLM\SYSTEM\CurrentControlSet\Control\CI\Config" /v VulnerableDriverBlocklistEnable /t REG_DWORD /d 0 /f
```

Reboot after changing this.

### 4. Build the overlay

From the repo root:

```powershell
cmake -B build -G "Visual Studio 18 2026"
cmake --build build --config RelWithDebInfo
```

### 5. Build the driver

```powershell
cd driver
.\build.bat
```

Produces `driver\read.sys`.

---

## Launch Sequence

**Order matters: map the driver BEFORE the game launches.**

### Step 1: Map the driver (elevated terminal)

```powershell
C:\Tools\kdmapper.exe --indPages C:\Users\disco\Desktop\overlay\driver\read.sys
```

> `--indPages` uses `MmAllocateIndependentPagesEx` for memory allocation, which avoids
> BSOD 0x50 on some systems.

Expected output: `[+] DriverEntry returned 0x0` (success).

The driver creates `\\.\OverlayRead` device via `IoCreateDriver`. It stays loaded until reboot — no unload needed between runs.

### Step 2: Launch the game

Start "ROB RUN.exe" normally.

### Step 3: Run the overlay (elevated terminal)

```powershell
.\build\RelWithDebInfo\overlay.exe --driver --debug
```

Flags:
- `--driver` — use kernel driver instead of RPM (required when EAC is active)
- `--debug` — show console with diagnostic output
- `--log <path>` — write debug output to file instead of console

Press **End** to close the overlay.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| "Driver not loaded" dialog | Device not created | Re-map with kdmapper |
| kdmapper fails silently | HVCI/VBS still on | Run `bcdedit` command above, reboot |
| `driver RPM test PEB: ok=0` | Game not running or PID wrong | Start game first, check with `tasklist /fi "imagename eq ROB RUN.exe"` |
| err=433 (NO_SUCH_DEVICE) | Device/symlink not created | Reboot, re-map fresh with `--indPages` |
| kdmapper 0xC0000022 | EAC blocking vulnerable driver | Close game before mapping, map first then launch game |
| Overlay launches but no entities | Offsets need updating | Sig/offsets are placeholders — update for current game version |

## RPM Fallback (no driver)

If the game is not protected by EAC (e.g. offline/modded):

```powershell
.\build\RelWithDebInfo\overlay.exe --debug
```

This uses ReadProcessMemory directly — no driver needed.
