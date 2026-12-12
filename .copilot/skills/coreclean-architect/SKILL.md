---
name: coreclean-architect
description: Tactical engineering playbook, Win32 NTFS MFT recipes, WebGL2 instanced rendering patterns, and Display 2 isolated verification protocols for CoreClean v1.0.0. Always load alongside AGENTS.md before writing or testing code.
---

# CoreClean v1.0.0 — Tactical Execution & Engineering Skill

This skill provides exact implementation patterns and verification procedures to fulfill `AGENTS.md` without hallucinations, Win32 API pitfalls, UI freezes, or Display 1 violations.

---

## 1. Mandatory Pre-Flight & Post-Flight Routine

Every autonomous task execution MUST follow this exact sequence:

1. **Version & Localization Guard:** Before modifying config files, verify `version` is `"1.0.0"` in `Cargo.toml`, `package.json`, and `src-tauri/tauri.conf.json`. Ensure 100% of user-facing strings, logs, and errors are in `en-US`.
2. **Scoped Implementation:** Implement only the active phase requested. Write complete, production-ready code with zero `TODO`, `FIXME`, `unimplemented!()`, or mock data.
3. **Static Quality Gate:** Run and pass with **0 errors and 0 warnings**:
   * `cargo check --manifest-path src-tauri/Cargo.toml`
   * `cargo clippy --manifest-path src-tauri/Cargo.toml -- -D warnings`
   * `cargo test --manifest-path src-tauri/Cargo.toml`
   * `npm run build`
4. **Isolated Live & Display 2 Verification:** Run CLI dry-run, local `/health` endpoint check, and optional GUI inspection strictly in `%TEMP%\coreclean_verify_<timestamp>` and strictly on **Display 2 (`X >= 1920`)**. Clean up the temp folder afterward.
5. **Sequential Turkish Report (`raporN.txt`):** Scan `C:\Users\Emre\Desktop\CoreClean\` for existing `rapor(\d+).txt` files, compute `N = max + 1` (default `1`), and write a comprehensive Turkish (`tr-TR`) summary to `C:\Users\Emre\Desktop\CoreClean\raporN.txt`.

---

## 2. NTFS MFT Parsing Blueprint (Rust + `windows` Crate)

When implementing or modifying the MFT scanner, enforce these exact low-level rules to prevent crashes, missing files, or inflated folder sizes:

* **Required `windows` Crate Features:**
  `Win32_Foundation`, `Win32_Storage_FileSystem`, `Win32_System_IO`, `Win32_System_Ioctl`, `Win32_System_Threading`, `Win32_System_Diagnostics_ToolHelp`.
* **MFT Record Validation & Fixup (USA):**
  1. Verify the 4-byte magic header equals `b"FILE"`. Skip `b"BAAD"` or zeroed records.
  2. Check record flags at offset `0x16`: bit `0x0001` (`IN_USE`) must be set; bit `0x0002` (`DIRECTORY`) marks folders.
  3. **Apply Update Sequence Array (Fixup) BEFORE reading attributes:** Read `usa_offset` (`u16` at `0x04`) and `usa_count` (`u16` at `0x06`). Replace the last 2 bytes of each 512-byte sector with the corresponding saved word in the USA table; verify the sector end matched the update sequence number (`usa[0]`).
* **Attribute Extraction Loop:**
  * Walk attributes starting at `first_attr_offset` (`u16` at `0x14`) until `0xFFFFFFFF`.
  * **`0x30` (`$FILE_NAME`):** A record can have multiple `$FILE_NAME` attributes (DOS 8.3 vs. Win32 long name). Read the namespace byte at offset `+0x41` inside the attribute body: prefer namespace `1` (Win32) or `3` (Win32 & DOS); only fall back to namespace `2` (DOS) if no Win32 name exists. Extract `parent_frn` (`u64` at `+0x00`, mask lower 48 bits: `val & 0x0000_FFFF_FFFF_FFFF`).
  * **`0x80` (`$DATA`):** Only process unnamed default data streams (`name_len == 0`) to avoid double-counting Alternate Data Streams (ADS). For resident attributes (`non_resident == 0`), use `value_length` (`u32` at `+0x10`). For non-resident attributes (`non_resident == 1`), use `real_size` (`u64` at `+0x30`) for logical size and `allocated_size` (`u64` at `+0x28`) for disk footprint.
* **Reparse Point Guard:** If file attributes contain `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0000_0400`), mark the node so bottom-up aggregation does NOT sum external mount targets or junction loops.
* **Non-Recursive Bottom-Up Aggregation:** Never use recursive function calls over directory trees (risks stack overflow on deep paths). Build a flat topological order (BFS queue from root FRN `5`) and iterate in reverse to accumulate child `size` into `parent.size`.

---

## 3. Zero-Copy Binary IPC & WebGL2 Pipeline

### 3.1. Rust Binary Response
* Pack visible culled nodes into `Vec<GpuNode>` (`#[repr(C)]`, 32 bytes per struct).
* Convert directly to `&[u8]` using `std::slice::from_raw_parts(nodes.as_ptr() as *const u8, nodes.len() * std::mem::size_of::<GpuNode>())` (or `bytemuck::cast_slice`) and return `tauri::ipc::Response::new(bytes.to_vec())`.

### 3.2. WebGL2 Instanced Setup (TypeScript)
* Wrap the IPC `ArrayBuffer` in `new Float32Array(buffer)` without copying.
* Use a single static unit quad (`[0,0, 1,0, 0,1, 1,1]`) and one dynamic instance `ARRAY_BUFFER` (`stride = 32` bytes):
  * `location = 1`: `vec4 a_rect` (`x, y, w, h` — offset `0`)
  * `location = 2`: `vec4 a_meta` (`depth, category_id, flags, heat` — offset `16`)
  * Call `gl.vertexAttribDivisor(1, 1)` and `gl.vertexAttribDivisor(2, 1)`.
* **Differential Buffer Updates:** Allocate the GPU VBO with a generous capacity (e.g., `8192 * 32` bytes using `gl.DYNAMIC_DRAW`). Only call `gl.bufferSubData(gl.ARRAY_BUFFER, 0, float32View)` when the viewport or dataset dirty flag is set.

### 3.3. CPU-Die Semantic Zoom Shader Rules
* Compute screen-space pixel dimensions of each quad in the vertex/fragment shader (`v_px_size = a_rect.zw * u_viewport_px * u_zoom`).
* Blend visual detail smoothly using `smoothstep`:
  * **Macro (`v_px_size < 48.0`):** Render architectural silicon die blocks with subtle PCB trace grids (`fract(v_world_pos * scale)`) and luminous border strokes.
  * **Meso (`48.0 .. 180.0`):** Reveal nested sub-circuit pads and thermal glow driven by `a_meta.w` (`heat`).
  * **Micro (`> 180.0`):** Render discrete transistor/cell structures with crisp pin contacts.
* **Junk Pulse:** Decode `is_junk = step(0.5, mod(a_meta.z, 2.0))`. Modulate amber/crimson emissive rim by `0.5 + 0.5 * sin(u_time * 3.0)` when `is_junk > 0.5`.

---

## 4. Safelist & Cleaner Execution Rules

* **Canonical Path Check:** Before any delete or vacuum action, resolve the full path, strip any `\\?\` extended-length prefix, lowercase it, and verify it does NOT start with or equal any entry in the hardcoded Safelist (`c:\windows\system32`, `c:\windows\syswow64`, `c:\windows\winsxs`, `c:\windows\boot`, `c:\program files`, `c:\program files (x86)`, or root NTFS metadata files `$mft`, `$logfile`, `$bitmap`, `pagefile.sys`, `hiberfil.sys`, `swapfile.sys`).
* **Process Lock Detection:** Before executing `VACUUM` on browser SQLite files, snapshot running processes via `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)` and skip databases belonging to active browser processes (`chrome.exe`, `msedge.exe`, `firefox.exe`, `brave.exe`, `opera.exe`).

---

## 5. Dual-Monitor Isolation & Verification Harness

* **Display 1 (`VG249QM5A`, `X: 0..1919`):** Off-limits. Never spawn visible windows, consoles, or cursor events here.
* **Display 2 (`VG249Q1R`, `X >= 1920`):**
  * When launching Tauri or a test window for visual/OCR inspection, configure initial window coordinates to `x: 2020, y: 80` before showing the window.
  * All background CLI / PowerShell verification commands MUST use `CREATE_NO_WINDOW` (`0x08000000`).
* **Isolated Temp Sandbox:**
  1. Create `%TEMP%\coreclean_verify_<unix_ts>` with sample dummy cache/log files and a protected dummy path.
  2. Run CLI dry-run against the sandbox and assert exact byte counts and safelist rejection.
  3. Query local health endpoint (`GET http://127.0.0.1:<port>/health`) and assert HTTP `200 OK` JSON payload (`{"status":"ok","app":"CoreClean","version":"1.0.0"}`).
  4. Delete `%TEMP%\coreclean_verify_<unix_ts>` recursively after tests pass.

### 6 Secondary Monitor (`Display 2` / `VG249Q1R`) GUI, Mouse & OCR Helper
When performing visual UI inspection, mouse automation, or screenshot/OCR capture, **always** bind exclusively to the non-primary monitor (`VG249Q1R`, `X >= 1920`) using this exact pattern:

```powershell
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class Win32Display {
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
}
"@

# Resolve Display 2 (VG249Q1R, non-primary)
$sec = [System.Windows.Forms.Screen]::AllScreens \vert{} Where-Object { -not$_.Primary } | Select-Object -First 1
if (-not $sec) { throw "Secondary monitor (Display 2) not detected; aborting GUI test to protect Display 1." }

# 1. Move any test GUI window (HWND) onto Display 2 immediately:
# [Win32Display]::SetWindowPos($hwnd, [IntPtr]::Zero, $sec.Bounds.X + 60,$sec.Bounds.Y + 60, 720, 760, 0x0040)

# 2. Clamp all mouse coordinates strictly inside Display 2:
# $targetX = [Math]::Max($sec.Bounds.Left, [Math]::Min($sec.Bounds.Right - 1, $sec.Bounds.X +$relX))
# $targetY = [Math]::Max($sec.Bounds.Top,  [Math]::Min($sec.Bounds.Bottom - 1, $sec.Bounds.Y +$relY))
# [Win32Display]::SetCursorPos($targetX,$targetY)

# 3. Capture screenshot / OCR image ONLY from Display 2:
$bmp = New-Object System.Drawing.Bitmap($sec.Bounds.Width, $sec.Bounds.Height)
$gfx = [System.Drawing.Graphics]::FromImage($bmp)
$gfx.CopyFromScreen($sec.Bounds.X, $sec.Bounds.Y, 0, 0,$sec.Bounds.Size)
$bmp.Save("$env:TEMP\coreblock_display2_ocr.png", [System.Drawing.Imaging.ImageFormat]::Png)
$gfx.Dispose();$bmp.Dispose()