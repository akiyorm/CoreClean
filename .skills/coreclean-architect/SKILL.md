---
name: coreclean-architect
description: Tactical engineering playbook, Win32 crate recipes, WebGL2 pre-allocated VBO & hybrid LOD shader patterns, and Display 2 isolated verification procedures for CoreClean v1.0.0. Always load alongside AGENTS.md before writing or testing code.
---

# CoreClean v1.0.0 — Tactical Implementation Playbook & Engineering Recipes

This skill provides exact implementation recipes and step-by-step execution workflows to fulfill the architectural contracts in `AGENTS.md` without Win32 API pitfalls, WebGL2 buffer overflows, LOD visual glitches, or Display 1 violations.

---

## 1. Mandatory 5-Step Pre-Flight & Post-Flight Workflow

Every autonomous task execution MUST follow this exact 5-step sequence:

1. **Localization & Version Lock Guard:** Ensure 100% of user-facing strings, logs, CLI output, and errors are in `en-US`, and verify the version string remains strictly `"1.0.0"` across `Cargo.toml`, `package.json`, `tauri.conf.json`, and UI headers.
2. **Scoped, Warning-Free Phase Implementation:** Implement only the active phase requested with complete, production-ready code (`0` `TODO`, `FIXME`, `unimplemented!()`, or mock data). Immediately wire all new modules and structs into active Tauri `#[tauri::command]` handlers, CLI subcommands, or executed unit tests within the same phase so `clippy` never flags `dead_code` (never use `#[allow(dead_code)]`).
3. **Static Quality Gate (0 Errors, 0 Warnings):** Run and pass:
   * `cargo check --manifest-path src-tauri/Cargo.toml`
   * `cargo clippy --manifest-path src-tauri/Cargo.toml -- -D warnings`
   * `cargo test --manifest-path src-tauri/Cargo.toml`
   * `npm run build`
4. **Isolated Live Sandbox & Display 2 Verification:** Execute live cleaner tests strictly inside `%TEMP%\coreclean_verify_<unix_ts>`, verify hardcoded safelist rejection strictly via dry-run (`execute: false`) against real OS protected paths, and run any GUI/OCR inspection strictly on **Display 2 (`X >= 1920`)**. Clean up the temp sandbox afterward.
5. **Mandatory Turkish Completion Report (`raporN.txt`):** Scan `C:\Projects\copilot-worktrees\CoreClean\studious-broccoli\Reports` for existing `rapor*.txt` files, compute `N = max_existing + 1` (starting at `1`), and write a comprehensive Turkish (`tr-TR`) summary report to `C:\Projects\copilot-worktrees\CoreClean\studious-broccoli\Reports\raporN.txt` covering completed tasks, modified files, build/clippy results, isolated CLI & dry-run safelist test results, performance metrics, `v1.0.0` version lock confirmation, and Display 1 isolation confirmation.

---

## 2. Win32 Crate & Process Execution Recipes

* **Required Crates & Features (`src-tauri/Cargo.toml`):**
  * `windows` features: `Win32_Foundation`, `Win32_Storage_FileSystem`, `Win32_System_IO`, `Win32_System_Ioctl`, `Win32_System_Threading`, `Win32_System_Diagnostics_ToolHelp`.
  * `bytemuck = { version = "1", features = ["derive"] }` (for zero-copy `Pod` / `Zeroable` binary slice casting).
* **Hidden Child Process Spawning (Rust):**
  Always attach `std::os::windows::process::CommandExt::creation_flags(0x08000000)` (`CREATE_NO_WINDOW`) when spawning CLI binaries, PowerShell checks, or test runners so zero console windows flash on Display 1.
* **Non-Recursive MFT Aggregation Recipe:**
  1. Allocate `Vec<FileNode>` and `Vec<u8>` name arena with upfront capacity estimates based on `$MFT` data stream size (`mft_bytes / 1024`).
  2. Perform USA sector fixup in-place on each 1024-byte buffer slice before reading attributes `0x30` and `0x80`.
  3. Build flat parent-to-children CSR/index links, traverse breadth-first from root FRN `5` into a flat `order: Vec<u32>`, and iterate `order.iter().rev()` to accumulate `size` upward (skipping nodes flagged with `FILE_ATTRIBUTE_REPARSE_POINT`).
* **NTFS `$DATA` (`0x80`) Parsing & Treemap Ratio Guarantee Recipe:**
  1. Check the `non_resident` flag (`attr[0x08]`) on unnamed (`name_len == 0`) `$DATA` (`0x80`) attributes:
     * When `non_resident == 0` (Resident MFT record): `logical_size = u32::from_le_bytes(attr[0x10..0x14]) as u64`.
     * When `non_resident == 1` (Non-resident cluster run): `logical_size = u64::from_le_bytes(attr[0x30..0x38])` (and optionally `alloc_size = u64::from_le_bytes(attr[0x28..0x30])` for secondary tooltip metadata).
  2. **Treemap Ratio Guarantee:** Enforce exact parent-child sum consistency (`parent.size == sum(children.size)` for all non-reparse children) so normalized treemap coordinates (`x, y, w, h` in `0.0..1.0`) never overflow or leave unallocated gaps inside parent bounds. Report any delta between OS volume used space (`GetDiskFreeSpaceExW`) and indexed MFT total (`$MFT`, `$LogFile`, `$Bitmap`, Shadow Copies) separately on the HUD as `"System / Unindexed Overhead"`.
  3. **Partial Top-K Culling Recipe ($\le 2.0\text{ ms}$ CPU Budget):** When visible candidates exceed `MAX_VISIBLE_NODES` (`262_144`), partition the top `262_144` nodes by area/depth in $O(N)$ using `candidates.select_nth_unstable_by(MAX_VISIBLE_NODES, ...)` followed immediately by `candidates.truncate(MAX_VISIBLE_NODES)` instead of a full $O(N \log N)$ sort.

---

## 3. WebGL2 Instanced Rendering, Zero-Copy Binary IPC & Hybrid LOD Recipes

### 3.1. Rust-Side Zero-Copy Binary IPC Recipe
* Annotate `GpuNode` with `#[repr(C)]` and `bytemuck` traits, enforcing the 32-byte layout at compile time:
  ```rust
  #[repr(C)]
  #[derive(Copy, Clone, Debug, bytemuck::Pod, bytemuck::Zeroable)]
  pub struct GpuNode {
      pub x: f32,
      pub y: f32,
      pub w: f32,
      pub h: f32,
      pub depth: f32,
      pub category_id: f32,
      pub flags: f32,
      pub heat: f32,
  }

  const _: () = assert!(
      std::mem::size_of::<GpuNode>() == 32 && std::mem::align_of::<GpuNode>() == 4
  );
  ```
* **Zero-Allocation Staging & Raw Binary Response:** Because Tauri v2's `tauri::ipc::Response::new` takes an owned `Vec<u8>` (`InvokeResponseBody::Raw`) rather than a borrowed `&[u8]`, either maintain a pre-allocated staging `Vec<u8>` (capacity `262_144 * 32` bytes), populate its `bytemuck::cast_slice_mut::<u8, GpuNode>` prefix in-place, truncate to `active_count * 32`, and transfer ownership via `Ok(tauri::ipc::Response::new(std::mem::take(&mut staging_buf)))` (re-allocating/swapping the buffer on next frame), OR perform a single contiguous bulk `memcpy` from an existing `GpuNode` slice via `Ok(tauri::ipc::Response::new(bytemuck::cast_slice(&visible_nodes).to_vec()))` with zero `serde_json` or per-node allocations.

### 3.2. Frontend-Side Zero-Copy `ArrayBuffer` View & Pre-Allocated VBO Setup (TypeScript)
* Define the shared capacity constant matching the backend culler:
  ```ts
  const MAX_VISIBLE_NODES = 262_144;
  const NODE_STRIDE_BYTES = 32; // 8 x f32
  const MAX_VBO_BYTES = MAX_VISIBLE_NODES * NODE_STRIDE_BYTES;
  ```
* At WebGL2 context initialization, allocate the instance `ARRAY_BUFFER` **once**:
  ```ts
  const instanceVbo = gl.createBuffer()!;
  gl.bindBuffer(gl.ARRAY_BUFFER, instanceVbo);
  gl.bufferData(gl.ARRAY_BUFFER, MAX_VBO_BYTES, gl.DYNAMIC_DRAW);

  // location = 1: vec4 a_rect (x, y, w, h — byte offset 0)
  gl.enableVertexAttribArray(1);
  gl.vertexAttribPointer(1, 4, gl.FLOAT, false, NODE_STRIDE_BYTES, 0);
  gl.vertexAttribDivisor(1, 1);

  // location = 2: vec4 a_meta (depth, category_id, flags, heat — byte offset 16)
  gl.enableVertexAttribArray(2);
  gl.vertexAttribPointer(2, 4, gl.FLOAT, false, NODE_STRIDE_BYTES, 16);
  gl.vertexAttribDivisor(2, 1);
  ```
* **Zero-Copy View & Differential Frame Upload:** When the dirty flag triggers and `invoke<ArrayBuffer>('get_visible_nodes', ...)` returns a raw `ArrayBuffer`, wrap it directly in a zero-copy typed view (`const view = new Float32Array(buffer);` — NEVER copy into a new JS array via `new Float32Array([...])` or `Array.from`), compute `const activeCount = Math.min(view.length >>> 3, MAX_VISIBLE_NODES);`, upload only the active byte slice via `gl.bufferSubData(gl.ARRAY_BUFFER, 0, view.subarray(0, activeCount * 8));`, and draw with `gl.drawArraysInstanced(gl.TRIANGLE_STRIP, 0, 4, activeCount);`. Never call `gl.bufferData` again on resize or zoom.

### 3.3. Hybrid Structural + Screen-Space Semantic Zoom Shader Recipe
* Decode node attributes in the vertex/fragment shaders:
  ```glsl
  vec2 v_px_size = a_rect.zw * u_viewport_px * u_zoom;
  float min_px = min(v_px_size.x, v_px_size.y);
  float depth = a_meta.x;
  float is_junk = step(0.5, mod(a_meta.z, 2.0));
  float is_locked = step(0.5, mod(floor(a_meta.z / 2.0), 2.0));
  float is_dir = step(0.5, mod(floor(a_meta.z / 4.0), 2.0));
  ```
* **Directory LOD (`is_dir > 0.5`):**
  * Compute `float meso_blend = smoothstep(48.0, 180.0, min_px) * smoothstep(0.5, 1.5, depth + u_zoom_level);`
  * **Macro (`meso_blend` near `0.0`):** Render unified silicon die blocks (`CPU Die`) with PCB trace grids (`fract(v_world_pos * scale)`) and luminous architectural borders.
  * **Meso (`meso_blend` toward `1.0`):** Cross-fade interior fill to translucent sub-circuit pads with thermal glow driven by `a_meta.w` (`heat`) so nested child blocks and files remain clearly visible inside.
* **Leaf File LOD (`is_dir < 0.5`):**
  * Never render Macro silicon die shells. Render discrete micro-transistors / data cells (`Micro View`) with crisp pin contacts whose internal trace detail scales smoothly via `smoothstep(2.0, 24.0, min_px)`.
* **Junk Pulse (`is_junk > 0.5`):**
  * Modulate amber/crimson emissive rim by `0.5 + 0.5 * sin(u_time * 3.0)` across all LOD levels, and animate inward energy discharge toward the die center during cleanup execution.

---

## 4. Browser Process Lock Detection Recipe

* Before running `VACUUM` on browser SQLite databases (`History`, `Cookies`, `places.sqlite`), take a process snapshot via `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)` and iterate with `Process32FirstW` / `Process32NextW`.
* Compare lowercased executable names against active browser processes (`chrome.exe`, `msedge.exe`, `firefox.exe`, `brave.exe`, `opera.exe`). If any owning browser is active, skip `VACUUM` and record the database as skipped in the cleaner report.

---

## 5. Dual-Monitor Isolation & Two-Stage Verification Harness

* **Display 1 (`VG249QM5A`, `X: 0..1919`):** Off-limits. Never spawn visible windows, consoles, or cursor events here.
* **Display 2 (`VG249Q1R`, `X >= 1920`):**
  * When launching Tauri or a test window for visual/OCR inspection, configure initial window position strictly inside Display 2 bounds (`X >= 1920`, e.g., `x: 1960, y: 40`) before showing the window.
  * Spawn all background CLI / PowerShell verification commands with `CREATE_NO_WINDOW` (`0x08000000`).
* **Two-Stage Sandbox & Safelist Verification Recipe:**
  1. **Stage A — Isolated Live Sandbox (`%TEMP%\coreclean_verify_<unix_ts>`):**
     * Create `%TEMP%\coreclean_verify_<unix_ts>` populated with sample dummy cache/log files (e.g., `cache_01.tmp`, `app_debug.log`).
     * Run CLI dry-run and live cleanup strictly targeting `%TEMP%\coreclean_verify_<unix_ts>`, asserting exact byte counts and verified deletion of the dummy files.
  2. **Stage B — Non-Destructive Hardcoded Safelist Dry-Run Check:**
     * Run a separate CLI invocation strictly in **dry-run mode (`--dry-run` / `execute: false`)** targeting real protected system paths (`C:\Windows\System32`, `C:\Program Files`, `C:\pagefile.sys`) and assert that every protected path is rejected/blocked by the compile-time safelist with `0` bytes eligible for deletion.
  3. **Teardown:** Recursively delete `%TEMP%\coreclean_verify_<unix_ts>` immediately after assertions pass.
