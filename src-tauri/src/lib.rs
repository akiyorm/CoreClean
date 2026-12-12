pub mod cache;
pub mod cleaner;
pub mod cli;
pub mod detect;
pub mod duplicates;
pub mod gpu_layout;
pub mod health;
pub mod identity;
pub mod incremental;
pub mod ipc_contract;
pub mod ipc_types;
pub mod mft;
pub mod platform;
pub mod rule_overrides;
pub mod saved_search;
pub mod search;
pub mod snapshot;

#[cfg(not(test))]
mod app_runtime {
    use std::collections::{HashMap, HashSet};
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use crate::gpu_layout::{
        build_gpu_layout_indexed, build_gpu_layout_indexed_from, category_id_for_root_name,
        cull_gpu_node_positions, cull_gpu_nodes, gpu_node_metadata_at_positions,
        layout_scratch_bytes, GpuViewport, MAX_LAYOUT_NODES, MAX_LAYOUT_SCRATCH_BYTES,
        MAX_VISIBLE_LABEL_BYTES,
    };
    use crate::ipc_contract::{validate_visible_metadata, LayoutRevision, VisibleGpuNodeMetadata};
    use crate::ipc_types::{gpu_nodes_as_bytes, GpuNode};
    use crate::{
        cache, cleaner, duplicates, health, incremental, mft, platform, rule_overrides,
        saved_search, search, snapshot,
    };
    use tauri::{Emitter, Manager};

    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_ROUND: u32 = 2;
    const BACKGROUND_SYNC_INTERVAL: Duration = Duration::from_secs(300);
    const FOCUS_SYNC_INTERVAL: Duration = Duration::from_secs(10);
    const EXIT_RUNNING: u8 = 0;
    const EXIT_FLUSHING: u8 = 1;
    const EXIT_READY: u8 = 2;

    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: *mut c_void,
            attribute: u32,
            value: *const c_void,
            value_size: u32,
        ) -> i32;
    }

    fn apply_rounded_window_corners(window: &tauri::WebviewWindow) -> Result<(), String> {
        let hwnd = window
            .hwnd()
            .map_err(|error| format!("Failed to obtain the CoreClean window handle: {error}"))?;
        let preference = DWMWCP_ROUND;
        let result = unsafe {
            DwmSetWindowAttribute(
                hwnd.0,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                (&preference as *const u32).cast::<c_void>(),
                size_of::<u32>() as u32,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(format!(
                "Windows rounded-corner preference is unavailable (HRESULT 0x{:08X}).",
                result as u32
            ))
        }
    }

    pub struct AppState {
        pub volume_index: Mutex<Option<mft::VolumeIndex>>,
        index_jobs: tauri::async_runtime::Mutex<()>,
        cache_writer: tauri::async_runtime::Mutex<()>,
        staged_checkpoints: Mutex<HashMap<u32, Vec<u8>>>,
        incremental: Mutex<IncrementalWork>,
        focus_sync_pending: AtomicBool,
        last_sync_check: Mutex<Option<Instant>>,
        exit_phase: AtomicU8,
        pub gpu_layout: Mutex<GpuLayout>,
        pub disk_monitor: Mutex<Option<platform::DiskMonitor>>,
        /// Baseline snapshot kept for the comparative scan view.
        pub scan_snapshot: Mutex<Option<snapshot::ScanSnapshot>>,
        /// Latest comparison between the baseline snapshot and the live index.
        pub scan_diff: Mutex<Option<Arc<snapshot::DiffState>>>,
        /// Unix timestamp when the active index was produced (full scan or cached load).
        pub last_scan_unix: Mutex<i64>,
        /// Verified Dry-Run plan awaiting single-use `execute_clean` confirmation.
        pub pending_clean_plan: Mutex<Option<cleaner::PendingCleanPlan>>,
    }

    #[derive(Default)]
    struct IncrementalWork {
        tree: incremental::TreeTotals,
        removed_in_app: HashSet<u64>,
        checkpoint_dirty: bool,
        stale: bool,
    }

    async fn with_index<T: Send + 'static>(
        app: tauri::AppHandle,
        work: impl FnOnce(&AppState, Option<&mft::VolumeIndex>) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let worker_app = app.clone();
        let state = app.state::<AppState>();
        let _job = state.index_jobs.lock().await;
        tauri::async_runtime::spawn_blocking(move || {
            let state = worker_app.state::<AppState>();
            let index = state
                .volume_index
                .lock()
                .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
            work(&state, index.as_ref())
        })
        .await
        .map_err(|err| format!("Volume index worker thread panicked: {err}"))?
    }

    pub struct GpuLayout {
        pub nodes: Arc<[GpuNode]>,
        pub node_indices: Arc<[usize]>,
        pub aggregate_sizes: Arc<[u64]>,
        pub active_root_id: usize,
        pub revision: LayoutRevision,
    }

    #[derive(Debug, Clone, serde::Serialize)]
    struct NodeInspection {
        path: String,
        size_bytes: u64,
        category: &'static str,
        junk: bool,
        reclaimable: bool,
        is_directory: bool,
    }

    fn category_name(category_id: f32) -> &'static str {
        match category_id as u8 {
            0 => "System",
            1 => "Applications",
            3 => "Media/Games",
            _ => "User Data",
        }
    }

    fn category_for_node(index: &mft::VolumeIndex, node_idx: usize) -> &'static str {
        let mut cursor = node_idx;
        let mut guard = 0usize;
        while cursor != mft::NTFS_ROOT_FRN as usize && guard < 256 {
            let Some(node) = index.nodes.get(cursor) else {
                break;
            };
            let parent = node.parent_frn as usize;
            if parent == cursor || parent >= index.nodes.len() {
                break;
            }
            if parent == mft::NTFS_ROOT_FRN as usize {
                return category_name(category_id_for_root_name(index.node_name(cursor)));
            }
            cursor = parent;
            guard += 1;
        }
        "User Data"
    }

    #[tauri::command]
    fn get_ntfs_volumes() -> Vec<String> {
        platform::list_ntfs_volumes()
    }

    #[tauri::command]
    fn get_runtime_metadata() -> platform::RuntimeMetadata {
        platform::RuntimeMetadata::collect()
    }

    #[tauri::command]
    async fn start_disk_monitor(
        volume: String,
        app: tauri::AppHandle,
    ) -> Result<platform::DiskTelemetry, String> {
        tauri::async_runtime::spawn_blocking(move || {
            let state = app.state::<AppState>();
            let mut monitor = state
                .disk_monitor
                .lock()
                .map_err(|_| String::from("Failed to acquire disk monitor state lock."))?;
            if let Some(active) = monitor.as_ref().filter(|active| active.volume() == volume) {
                return active.acknowledge_scan();
            }
            let previous = monitor.replace(platform::DiskMonitor::start(volume)?);
            let first_monitor = previous.is_none();
            let result = monitor
                .as_ref()
                .ok_or_else(|| String::from("Disk monitor failed to initialize."))?
                .snapshot();
            drop(monitor);
            drop(previous);
            if first_monitor {
                start_volume_forecast(app.clone());
            }
            result
        })
        .await
        .map_err(|err| format!("Disk monitor worker thread panicked: {err}"))?
    }

    #[tauri::command]
    async fn get_disk_telemetry(
        state: tauri::State<'_, AppState>,
    ) -> Result<platform::DiskTelemetry, String> {
        state
            .disk_monitor
            .lock()
            .map_err(|_| String::from("Failed to acquire disk monitor state lock."))?
            .as_ref()
            .ok_or_else(|| String::from("Select an NTFS volume to start live disk monitoring."))?
            .snapshot()
    }

    #[tauri::command]
    async fn scan_volume(
        volume: String,
        app: tauri::AppHandle,
    ) -> Result<mft::ScanSummary, String> {
        let state = app.state::<AppState>();
        let _job = state.index_jobs.lock().await;
        let baseline_serial = state
            .scan_snapshot
            .lock()
            .map_err(|_| String::from("Failed to acquire scan snapshot state lock."))?
            .as_ref()
            .map(|baseline| baseline.volume_serial);
        let (index, tree, summary, next_baseline, (gpu_nodes, node_indices, aggregate_sizes)) =
            tauri::async_runtime::spawn_blocking(move || -> Result<_, String> {
                let index = match mft::scan_ntfs_volume(&volume) {
                    Ok(index) => index,
                    Err(err) if mft::is_access_denied_error(&err) => {
                        platform::scan_ntfs_volume_via_elevated_helper(&volume)?
                    }
                    Err(err) => return Err(err),
                };
                let tree = incremental::TreeTotals::new(&index)?;
                let (gpu_nodes, node_indices, aggregate_sizes) = build_gpu_layout_indexed(&index);
                let summary = index.summary(20);
                let baseline = (baseline_serial != Some(index.volume_serial))
                    .then(|| snapshot::ScanSnapshot::capture(&index));
                Ok((
                    index,
                    tree,
                    summary,
                    baseline,
                    (
                        Arc::<[GpuNode]>::from(gpu_nodes),
                        Arc::<[usize]>::from(node_indices),
                        Arc::<[u64]>::from(aggregate_sizes),
                    ),
                ))
            })
            .await
            .map_err(|err| format!("MFT worker thread panicked: {err}"))??;

        stage_displaced_index(&app, index.volume_serial).await?;
        let mut volume_index = state
            .volume_index
            .lock()
            .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
        let mut gpu_layout = state
            .gpu_layout
            .lock()
            .map_err(|_| String::from("Failed to acquire GPU layout state lock."))?;
        let revision = gpu_layout.revision.next();
        *volume_index = Some(index);
        *gpu_layout = GpuLayout {
            nodes: gpu_nodes,
            node_indices,
            aggregate_sizes,
            active_root_id: mft::NTFS_ROOT_FRN as usize,
            revision,
        };
        if let Some(baseline) = next_baseline {
            *state
                .scan_snapshot
                .lock()
                .map_err(|_| String::from("Failed to acquire scan snapshot state lock."))? =
                Some(baseline);
        }
        *state
            .last_scan_unix
            .lock()
            .map_err(|_| String::from("Failed to acquire scan timestamp state lock."))? =
            health::unix_now();
        *state
            .scan_diff
            .lock()
            .map_err(|_| String::from("Failed to acquire scan diff state lock."))? = None;
        reset_incremental_work(&state, tree, true)?;

        Ok(summary)
    }

    fn publish_layout(
        state: &AppState,
        index: &mft::VolumeIndex,
        root: usize,
    ) -> Result<LayoutRevision, String> {
        let (nodes, node_indices, aggregate_sizes) = build_gpu_layout_indexed_from(index, root);
        let mut layout = state
            .gpu_layout
            .lock()
            .map_err(|_| "GPU layout is unavailable.")?;
        let revision = layout.revision.next();
        *layout = GpuLayout {
            nodes: Arc::from(nodes),
            node_indices: Arc::from(node_indices),
            aggregate_sizes: Arc::from(aggregate_sizes),
            active_root_id: root,
            revision,
        };
        Ok(revision)
    }

    fn is_in_subtree(index: &mft::VolumeIndex, mut record: usize, root: usize) -> bool {
        for _ in 0..256 {
            if record == root {
                return true;
            }
            let Some(node) = index.nodes.get(record).filter(|node| node.is_in_use()) else {
                return false;
            };
            let parent = node.parent_frn as usize;
            if parent == record
                || !index
                    .nodes
                    .get(parent)
                    .is_some_and(|node| node.is_in_use() && node.is_dir() && !node.is_reparse())
            {
                return false;
            }
            record = parent;
        }
        false
    }

    #[tauri::command]
    async fn set_active_layout_root(
        node_index: usize,
        app: tauri::AppHandle,
    ) -> Result<String, String> {
        with_index(app, move |state, index| {
            let index = index.ok_or("No NTFS volume is currently indexed.")?;
            if !index
                .nodes
                .get(node_index)
                .is_some_and(|node| node.is_in_use() && node.is_dir() && !node.is_reparse())
            {
                return Err(String::from(
                    "The selected directory is no longer available.",
                ));
            }
            publish_layout(state, index, node_index)?;
            Ok(index.build_full_path(node_index))
        })
        .await
    }

    #[tauri::command]
    async fn inspect_gpu_node(
        node_index: usize,
        app: tauri::AppHandle,
    ) -> Result<Option<NodeInspection>, String> {
        with_index(app, move |_, index| {
            let Some(index) = index else {
                return Ok(None);
            };
            let Some(node) = index.nodes.get(node_index).filter(|node| node.is_in_use()) else {
                return Ok(None);
            };
            let path = index.build_full_path(node_index);
            let junk = node.flags & mft::NODE_FLAG_JUNK != 0;
            Ok(Some(NodeInspection {
                reclaimable: junk && !cleaner::is_safelisted_path(&path),
                path,
                size_bytes: node.size,
                category: category_for_node(index, node_index),
                junk,
                is_directory: node.is_dir(),
            }))
        })
        .await
    }

    #[tauri::command]
    async fn open_node_in_explorer(node_index: usize, app: tauri::AppHandle) -> Result<(), String> {
        let path = with_index(app, move |_, index| {
            let index = index.ok_or("No NTFS volume is currently indexed.")?;
            if !index
                .nodes
                .get(node_index)
                .is_some_and(|node| node.is_in_use())
            {
                return Err(String::from(
                    "The selected map item is no longer available.",
                ));
            }
            Ok(index.build_full_path(node_index))
        })
        .await?;

        if crate::gpu_layout::is_win32_protected_path(&path) {
            return Err(String::from("This Win32 system item is protected."));
        }

        tauri::async_runtime::spawn_blocking(move || platform::open_in_explorer(&path))
            .await
            .map_err(|err| format!("Explorer launch worker thread panicked: {err}"))?
    }

    #[tauri::command]
    async fn get_audit_history() -> Result<Vec<cleaner::AuditHistoryEntry>, String> {
        tauri::async_runtime::spawn_blocking(cleaner::read_audit_history)
            .await
            .map_err(|err| format!("Audit history worker thread panicked: {err}"))?
    }

    #[tauri::command]
    async fn get_audit_issue_items(audit_id: i64) -> Result<Vec<cleaner::AuditIssueEntry>, String> {
        tauri::async_runtime::spawn_blocking(move || cleaner::read_audit_issue_items(audit_id))
            .await
            .map_err(|err| format!("Audit item worker thread panicked: {err}"))?
    }

    #[tauri::command]
    async fn get_visible_gpu_nodes(
        viewport: GpuViewport,
        state: tauri::State<'_, AppState>,
    ) -> Result<tauri::ipc::Response, String> {
        let viewport = viewport.validate()?;
        let layout = state
            .gpu_layout
            .lock()
            .map_err(|_| String::from("Failed to acquire GPU layout state lock."))?
            .nodes
            .clone();
        let bytes = tauri::async_runtime::spawn_blocking(move || {
            let visible = cull_gpu_nodes(&layout, viewport);
            gpu_nodes_as_bytes(&visible).to_vec()
        })
        .await
        .map_err(|err| format!("GPU viewport worker thread panicked: {err}"))?;

        Ok(tauri::ipc::Response::new(bytes))
    }

    #[tauri::command]
    fn get_gpu_layout_revision(state: tauri::State<'_, AppState>) -> Result<u64, String> {
        Ok(state
            .gpu_layout
            .lock()
            .map_err(|_| String::from("Failed to acquire GPU layout state lock."))?
            .revision
            .value())
    }

    #[tauri::command]
    async fn get_visible_gpu_node_metadata(
        viewport: GpuViewport,
        app: tauri::AppHandle,
    ) -> Result<VisibleGpuNodeMetadata, String> {
        let viewport = viewport.validate()?;
        with_index(app, move |state, index| {
            let (nodes, node_indices, aggregate_sizes, layout_revision) = {
                let layout = state
                    .gpu_layout
                    .lock()
                    .map_err(|_| "GPU layout is unavailable.")?;
                if layout.nodes.len() != layout.node_indices.len()
                    || layout.nodes.len() != layout.aggregate_sizes.len()
                {
                    return Err(String::from(
                        "GPU layout and metadata source buffers have different lengths.",
                    ));
                }
                (
                    layout.nodes.clone(),
                    layout.node_indices.clone(),
                    layout.aggregate_sizes.clone(),
                    layout.revision.value(),
                )
            };
            let visible_positions = cull_gpu_node_positions(&nodes, viewport);
            if visible_positions.is_empty() {
                return Ok(VisibleGpuNodeMetadata {
                    layout_revision,
                    indices: Vec::new(),
                    labels: Vec::new(),
                });
            }
            let index = index.ok_or("GPU metadata is unavailable without a volume index.")?;
            let diff = state
                .scan_diff
                .lock()
                .map_err(|_| "Scan diff state is unavailable.")?;
            let (indices, labels) = gpu_node_metadata_at_positions(
                &nodes,
                &node_indices,
                &aggregate_sizes,
                index,
                diff.as_deref().map(|state| &state.index),
                &visible_positions,
            )?;
            validate_visible_metadata(visible_positions.len(), &indices, &labels)?;
            Ok(VisibleGpuNodeMetadata {
                layout_revision,
                indices,
                labels,
            })
        })
        .await
    }

    #[derive(Debug, Clone, serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct SearchFocusResult {
        node_index: usize,
        path: String,
        layout_root_id: usize,
        layout_revision: u64,
    }

    #[derive(Debug, Clone, serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct IncrementalSyncReport {
        applied: bool,
        volume: String,
        requires_full_rescan: bool,
        reason: String,
        created: u64,
        deleted: u64,
        renamed: u64,
        resized: u64,
        updated: u64,
        replayed_records: usize,
        total_files: u64,
        total_dirs: u64,
        total_bytes: u64,
        next_usn: i64,
        layout_revision: u64,
        layout_changed: bool,
        returned_to_root: bool,
    }

    impl IncrementalSyncReport {
        fn pending(reason: String, requires_full_rescan: bool, index: &mft::VolumeIndex) -> Self {
            Self {
                applied: false,
                volume: index.volume_root.clone(),
                requires_full_rescan,
                reason,
                created: 0,
                deleted: 0,
                renamed: 0,
                resized: 0,
                updated: 0,
                replayed_records: 0,
                total_files: index.total_files,
                total_dirs: index.total_dirs,
                total_bytes: index.total_bytes,
                next_usn: index.journal_next_usn,
                layout_revision: 0,
                layout_changed: false,
                returned_to_root: false,
            }
        }
    }

    #[derive(Debug, Clone, serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct SnapshotCapture {
        captured_unix: i64,
        total_bytes: u64,
        node_count: usize,
        volume_serial: String,
    }

    #[tauri::command]
    async fn search_volume_index(
        query: String,
        limit: Option<usize>,
        app: tauri::AppHandle,
    ) -> Result<search::SearchReport, String> {
        with_index(app, move |_, index| {
            let index = index.ok_or("Index an NTFS volume before searching it.")?;
            search::search_index(index, &query, limit.unwrap_or(40))
        })
        .await
    }

    #[tauri::command]
    async fn focus_search_result(
        node_index: usize,
        expected_path: Option<String>,
        app: tauri::AppHandle,
    ) -> Result<SearchFocusResult, String> {
        with_index(app, move |state, index| {
            let index = index.ok_or("Index an NTFS volume before searching it.")?;
            let layout_root_id = search::resolve_layout_root(index, node_index)?;
            let path = index.build_full_path(node_index);
            if expected_path
                .as_ref()
                .is_some_and(|expected| expected != &path)
            {
                return Err(String::from(
                    "This search result changed. Run the search again.",
                ));
            }
            let layout_revision = publish_layout(state, index, layout_root_id)?.value();
            Ok(SearchFocusResult {
                node_index,
                path,
                layout_root_id,
                layout_revision,
            })
        })
        .await
    }

    fn reset_incremental_work(
        state: &AppState,
        tree: incremental::TreeTotals,
        checkpoint_dirty: bool,
    ) -> Result<(), String> {
        let mut work = state
            .incremental
            .lock()
            .map_err(|_| "Incremental state is unavailable.")?;
        *work = IncrementalWork {
            tree,
            checkpoint_dirty,
            ..IncrementalWork::default()
        };
        Ok(())
    }

    fn is_checkpoint_name(name: &str) -> bool {
        let Some((serial, suffix)) = name
            .strip_prefix("index_cache_")
            .and_then(|name| name.split_once('.'))
        else {
            return false;
        };
        serial.len() == 8
            && serial.bytes().all(|byte| byte.is_ascii_hexdigit())
            && (suffix == "ccidx"
                || suffix == "ccidx.tmp"
                || suffix
                    .strip_prefix("ccidx.")
                    .and_then(|suffix| suffix.strip_suffix(".tmp"))
                    .is_some_and(|pid| {
                        !pid.is_empty() && pid.bytes().all(|byte| byte.is_ascii_digit())
                    }))
    }

    // Preserve dirty checkpoints when another volume replaces the active index.
    // Compression is done in memory. Only the timer and exit handler publish files.
    async fn stage_displaced_index(app: &tauri::AppHandle, next_serial: u32) -> Result<(), String> {
        let app = app.clone();
        tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
            let state = app.state::<AppState>();
            let pending = {
                let index = state
                    .volume_index
                    .lock()
                    .map_err(|_| "Volume index is unavailable.")?;
                let work = state
                    .incremental
                    .lock()
                    .map_err(|_| "Incremental state is unavailable.")?;
                if !work.checkpoint_dirty {
                    return Ok(());
                }
                let Some(index) = index
                    .as_ref()
                    .filter(|index| index.volume_serial != next_serial)
                else {
                    return Ok(());
                };
                (
                    index.volume_serial,
                    cache::encode_scan_cache(index, health::unix_now()),
                )
            };
            let compressed = cache::compress_scan_cache(&pending.1)?;
            state
                .staged_checkpoints
                .lock()
                .map_err(|_| "Staged cache checkpoints are unavailable.")?
                .insert(pending.0, compressed);
            Ok(())
        })
        .await
        .map_err(|err| format!("Cache staging worker thread panicked: {err}"))?
    }

    async fn flush_checkpoint(app: &tauri::AppHandle) -> Result<(), String> {
        let state = app.state::<AppState>();
        let _writer = state.cache_writer.lock().await;
        let job = state.index_jobs.lock().await;
        let worker_app = app.clone();
        let staged = tauri::async_runtime::spawn_blocking(move || -> Result<_, String> {
            let state = worker_app.state::<AppState>();
            let active = {
                let index = state
                    .volume_index
                    .lock()
                    .map_err(|_| "Volume index is unavailable.")?;
                let work = state
                    .incremental
                    .lock()
                    .map_err(|_| "Incremental state is unavailable.")?;
                index
                    .as_ref()
                    .filter(|_| work.checkpoint_dirty)
                    .map(|index| {
                        (
                            index.volume_serial,
                            cache::encode_scan_cache(index, health::unix_now()),
                        )
                    })
            };
            let compressed = active
                .map(|(serial, payload)| {
                    cache::compress_scan_cache(&payload).map(|compressed| (serial, compressed))
                })
                .transpose()?;
            let mut staged = state
                .staged_checkpoints
                .lock()
                .map_err(|_| "Staged cache checkpoints are unavailable.")?;
            if let Some((serial, compressed)) = compressed {
                state
                    .incremental
                    .lock()
                    .map_err(|_| "Incremental state is unavailable.")?
                    .checkpoint_dirty = false;
                staged.insert(serial, compressed);
            }
            Ok(std::mem::take(&mut *staged))
        })
        .await
        .map_err(|err| format!("Cache snapshot worker thread panicked: {err}"))??;
        drop(job);
        if staged.is_empty() {
            return Ok(());
        }

        let worker_app = app.clone();
        tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
            let state = worker_app.state::<AppState>();
            let mut failure = None;
            for (serial, compressed) in staged {
                if let Err(error) = cache::save_compressed_scan_cache(serial, &compressed) {
                    state
                        .staged_checkpoints
                        .lock()
                        .map_err(|_| "Staged cache checkpoints are unavailable.")?
                        .entry(serial)
                        .or_insert(compressed);
                    failure.get_or_insert(error);
                }
            }
            failure.map_or(Ok(()), Err)
        })
        .await
        .map_err(|err| format!("Cache checkpoint worker thread panicked: {err}"))?
    }

    async fn sync_index_incremental(app: &tauri::AppHandle) -> Result<(), String> {
        let state = app.state::<AppState>();
        let _job = state.index_jobs.lock().await;
        if state.exit_phase.load(Ordering::Acquire) != EXIT_RUNNING {
            return Ok(());
        }
        let worker_app = app.clone();
        let report = tauri::async_runtime::spawn_blocking(move || {
            replay_incremental(&worker_app.state::<AppState>())
        })
        .await
        .map_err(|err| format!("USN sync worker thread panicked: {err}"))??;
        if let Some(report) = report {
            app.emit("incremental-index-update", report)
                .map_err(|err| format!("Failed to send the live index update: {err}"))?;
        }
        Ok(())
    }

    fn replay_incremental(state: &AppState) -> Result<Option<IncrementalSyncReport>, String> {
        let (volume, serial, baseline) = {
            let index = state
                .volume_index
                .lock()
                .map_err(|_| "Volume index is unavailable.")?;
            let Some(index) = index.as_ref() else {
                return Ok(None);
            };
            (
                index.volume_root.clone(),
                index.volume_serial,
                incremental::UsnBaseline::from_index(index),
            )
        };
        if state
            .incremental
            .lock()
            .map_err(|_| "Incremental state is unavailable.")?
            .stale
        {
            return Ok(None);
        }
        {
            let mut last = state
                .last_sync_check
                .lock()
                .map_err(|_| "Sync timing state is unavailable.")?;
            if last.is_some_and(|last| last.elapsed() < FOCUS_SYNC_INTERVAL) {
                return Ok(None);
            }
            *last = Some(Instant::now());
        }
        let outcome = incremental::read_changes(&volume, serial, baseline);
        let mut guard = state
            .volume_index
            .lock()
            .map_err(|_| "Volume index is unavailable.")?;
        let index = guard
            .as_mut()
            .ok_or("No NTFS volume is currently indexed.")?;
        let mut work = state
            .incremental
            .lock()
            .map_err(|_| "Incremental state is unavailable.")?;
        let (next_usn, mut changes) = match outcome {
            incremental::UsnSyncOutcome::Unavailable { .. } => return Ok(None),
            incremental::UsnSyncOutcome::Stale { reason } => {
                work.stale = true;
                return Ok(Some(IncrementalSyncReport::pending(reason, true, index)));
            }
            incremental::UsnSyncOutcome::Applied { next_usn, changes } => (next_usn, changes),
        };
        if changes.iter().any(|change| {
            is_checkpoint_name(&change.name) || change.name.eq_ignore_ascii_case("Cache")
        }) {
            let cache_path = cache::cache_file_path(serial);
            if let Some(folder) = cache_path
                .parent()
                .and_then(|folder| crate::identity::capture_path_identity(folder).ok())
                .filter(|folder| folder.volume_serial == serial)
            {
                changes.retain(|change| {
                    let cache_file =
                        change.parent_frn == folder.file_id && is_checkpoint_name(&change.name);
                    let new_cache_directory = change.frn == folder.file_id
                        && change.reason & incremental::USN_REASON_FILE_CREATE != 0;
                    !cache_file && !new_cache_directory
                });
            }
        }
        let removed = &mut work.removed_in_app;
        changes.retain(|change| {
            if !removed.contains(&change.frn) {
                return true;
            }
            if change.reason & incremental::USN_REASON_FILE_DELETE != 0 {
                removed.remove(&change.frn);
            }
            false
        });
        if changes.is_empty() {
            index.journal_next_usn = next_usn;
            return Ok(None);
        }

        let mut report = IncrementalSyncReport::pending(String::new(), false, index);
        let volume_root = mft::NTFS_ROOT_FRN as usize;
        let (root, old_root) = {
            let layout = state
                .gpu_layout
                .lock()
                .map_err(|_| "GPU layout is unavailable.")?;
            let root = layout.active_root_id;
            (root, index.nodes.get(root).copied())
        };
        let previous_root_path = (root != volume_root).then(|| index.build_full_path(root));
        let previous_bytes = index.total_bytes;
        let stats = match incremental::apply_changes(index, &mut work.tree, &changes) {
            Ok(stats) => stats,
            Err(reason) => {
                work.stale = true;
                return Ok(Some(IncrementalSyncReport::pending(reason, true, index)));
            }
        };
        index.journal_next_usn = next_usn;
        report.next_usn = next_usn;
        report.replayed_records = changes.len();
        if stats.changed_nodes.is_empty() {
            return Ok(None);
        }
        work.checkpoint_dirty = true;
        drop(work);

        // Keep geometry and its file-record lookup on the same published index.
        let root_available = index.nodes.get(root).is_some_and(|node| {
            node.is_in_use()
                && node.is_dir()
                && !node.is_reparse()
                && old_root.is_some_and(|old| old.sequence == node.sequence)
        }) && previous_root_path.as_ref().is_none_or(|path| {
            is_in_subtree(index, root, volume_root) && index.build_full_path(root) == *path
        });
        let active_root = if root_available { root } else { volume_root };
        report.returned_to_root = active_root != root;
        if report.returned_to_root
            || previous_bytes != index.total_bytes
            || stats.changed_nodes.iter().any(|change| {
                let record = change.record;
                let old_parent = change.previous.parent_frn as usize;
                change.affects_layout
                    && (root == volume_root
                        || is_in_subtree(index, record, root)
                        || is_in_subtree(index, old_parent, root)
                        || is_in_subtree(index, root, record))
            })
        {
            report.layout_revision = publish_layout(state, index, active_root)?.value();
            report.layout_changed = true;
        }
        *state
            .scan_diff
            .lock()
            .map_err(|_| "Scan diff state is unavailable.")? = None;
        report.applied = true;
        report.reason = String::from("USN Journal changes applied to the index.");
        report.created = stats.created;
        report.deleted = stats.deleted;
        report.renamed = stats.renamed;
        report.resized = stats.resized;
        report.updated = stats.updated;
        report.total_files = stats.total_files;
        report.total_dirs = stats.total_dirs;
        report.total_bytes = stats.total_bytes;
        Ok(Some(report))
    }

    #[tauri::command]
    async fn get_scan_diff(app: tauri::AppHandle) -> Result<Option<snapshot::ScanDiff>, String> {
        with_index(app, |state, index| {
            let baseline = state
                .scan_snapshot
                .lock()
                .map_err(|_| "Scan snapshot state is unavailable.")?;
            let Some(baseline) = baseline.as_ref() else {
                return Ok(None);
            };
            let index = index.ok_or("Index an NTFS volume before comparing scan snapshots.")?;
            if baseline.volume_serial != index.volume_serial {
                return Ok(None);
            }
            let mut diff = state
                .scan_diff
                .lock()
                .map_err(|_| "Scan diff state is unavailable.")?;
            let computed = diff.get_or_insert_with(|| Arc::new(snapshot::compare(baseline, index)));
            Ok(Some(computed.summary.clone()))
        })
        .await
    }

    #[tauri::command]
    async fn capture_baseline_snapshot(app: tauri::AppHandle) -> Result<SnapshotCapture, String> {
        with_index(app, |state, index| {
            let index =
                index.ok_or("Index an NTFS volume before capturing a baseline snapshot.")?;
            let capture = snapshot::ScanSnapshot::capture(index);
            let result = SnapshotCapture {
                captured_unix: capture.captured_unix,
                total_bytes: capture.total_bytes,
                node_count: capture.nodes.len(),
                volume_serial: format!("0x{:08X}", capture.volume_serial),
            };
            *state
                .scan_snapshot
                .lock()
                .map_err(|_| "Scan snapshot state is unavailable.")? = Some(capture);
            *state
                .scan_diff
                .lock()
                .map_err(|_| "Scan diff state is unavailable.")? = None;
            Ok(result)
        })
        .await
    }

    /// Memory and simplification state of the currently published layout.
    #[derive(Debug, Clone, serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct LayoutStatus {
        layout_revision: u64,
        total_nodes: usize,
        emitted_nodes: usize,
        scratch_bytes: usize,
        scratch_budget_bytes: usize,
        node_budget: usize,
        label_budget_bytes: usize,
        simplified: bool,
        flat: bool,
    }

    #[tauri::command]
    async fn scan_duplicate_candidates(
        min_size_bytes: Option<u64>,
        app: tauri::AppHandle,
    ) -> Result<duplicates::DuplicateCandidateReport, String> {
        with_index(app, move |_, index| {
            let index =
                index.ok_or("Index an NTFS volume before narrowing duplicate candidates.")?;
            Ok(duplicates::scan_candidates(
                index,
                min_size_bytes.unwrap_or(duplicates::DEFAULT_MIN_DUPLICATE_BYTES),
            ))
        })
        .await
    }

    /// Hashes pre-narrowed candidates in a worker thread; reporting only, never deletes.
    #[tauri::command]
    async fn hash_duplicate_files(
        min_size_bytes: Option<u64>,
        app: tauri::AppHandle,
    ) -> Result<duplicates::DuplicateReport, String> {
        let min_size = min_size_bytes.unwrap_or(duplicates::DEFAULT_MIN_DUPLICATE_BYTES);
        let candidates = with_index(app, move |_, index| {
            let index = index.ok_or("Index an NTFS volume before hashing duplicate candidates.")?;
            Ok(duplicates::collect_candidate_files(index, min_size))
        })
        .await?;
        tauri::async_runtime::spawn_blocking(move || {
            duplicates::find_duplicates_in(candidates, min_size)
        })
        .await
        .map_err(|err| format!("Duplicate hashing worker thread panicked: {err}"))
    }

    #[tauri::command]
    async fn get_cleaner_rules() -> Result<Vec<cleaner::CleanerRuleView>, String> {
        tauri::async_runtime::spawn_blocking(|| cleaner::list_rule_views(None, None))
            .await
            .map_err(|error| format!("Could not read cleaner settings: {error}"))?
    }

    #[tauri::command]
    fn save_cleaner_rule_override(
        entry: rule_overrides::RuleOverride,
        state: tauri::State<'_, AppState>,
    ) -> Result<rule_overrides::RuleOverride, String> {
        let saved = rule_overrides::save_override_to(&cleaner::resolve_audit_db_path(None), &entry)?;
        if let Ok(mut pending) = state.pending_clean_plan.lock() {
            *pending = None;
        }
        Ok(saved)
    }

    #[tauri::command]
    fn reset_cleaner_rule_override(
        rule_id: Option<String>,
        state: tauri::State<'_, AppState>,
    ) -> Result<usize, String> {
        let removed = rule_overrides::clear_overrides_in(
            &cleaner::resolve_audit_db_path(None),
            rule_id.as_deref(),
        )?;
        if let Ok(mut pending) = state.pending_clean_plan.lock() {
            *pending = None;
        }
        Ok(removed)
    }

    #[tauri::command]
    async fn get_layout_status(app: tauri::AppHandle) -> Result<LayoutStatus, String> {
        with_index(app, |state, index| {
            let layout = state
                .gpu_layout
                .lock()
                .map_err(|_| "GPU layout is unavailable.")?;
            let total_nodes = index.map_or(0, |index| index.nodes.len());
            let scratch_bytes = layout_scratch_bytes(total_nodes, total_nodes.saturating_sub(1));
            let flat = scratch_bytes > MAX_LAYOUT_SCRATCH_BYTES;
            Ok(LayoutStatus {
                layout_revision: layout.revision.value(),
                total_nodes,
                emitted_nodes: layout.nodes.len(),
                scratch_bytes,
                scratch_budget_bytes: MAX_LAYOUT_SCRATCH_BYTES,
                node_budget: MAX_LAYOUT_NODES,
                label_budget_bytes: MAX_VISIBLE_LABEL_BYTES,
                simplified: total_nodes > MAX_LAYOUT_NODES || flat,
                flat,
            })
        })
        .await
    }

    type IndexedGpuLayout = (Vec<GpuNode>, Vec<usize>, Vec<u64>);

    fn take_index_for_cleaner(
        state: &tauri::State<'_, AppState>,
    ) -> Result<(usize, LayoutRevision, Option<mft::VolumeIndex>), String> {
        let mut volume_index = state
            .volume_index
            .lock()
            .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
        let gpu_layout = state
            .gpu_layout
            .lock()
            .map_err(|_| String::from("Failed to acquire GPU layout state lock."))?;
        Ok((
            gpu_layout.active_root_id,
            gpu_layout.revision,
            volume_index.take(),
        ))
    }

    fn restore_index_after_cleaner(
        state: &tauri::State<'_, AppState>,
        active_root_id: usize,
        expected_revision: LayoutRevision,
        returned_index: Option<mft::VolumeIndex>,
        gpu_layout: Option<IndexedGpuLayout>,
    ) -> Result<(), String> {
        let next_revision = expected_revision.next();
        let mut volume_index = state
            .volume_index
            .lock()
            .map_err(|_| String::from("Failed to restore volume index state lock."))?;
        let mut current_gpu_layout = state
            .gpu_layout
            .lock()
            .map_err(|_| String::from("Failed to acquire GPU layout state lock."))?;
        if volume_index.is_none() && current_gpu_layout.revision.is_current(expected_revision) {
            *volume_index = returned_index;
            if let Some((nodes, node_indices, aggregate_sizes)) = gpu_layout {
                *current_gpu_layout = GpuLayout {
                    nodes: Arc::<[GpuNode]>::from(nodes),
                    node_indices: Arc::<[usize]>::from(node_indices),
                    aggregate_sizes: Arc::<[u64]>::from(aggregate_sizes),
                    active_root_id,
                    revision: next_revision,
                };
            }
        }
        Ok(())
    }

    #[tauri::command]
    async fn preview_clean(
        options: cleaner::PreviewCleanOptions,
        state: tauri::State<'_, AppState>,
    ) -> Result<cleaner::CleanReport, String> {
        let _job = state.index_jobs.lock().await;
        let (active_root_id, expected_revision, mut owned_index) = take_index_for_cleaner(&state)?;

        let (returned_index, result, gpu_layout) =
            tauri::async_runtime::spawn_blocking(move || {
                let res = cleaner::preview_cleaner(owned_index.as_mut(), &options);
                let layout = owned_index
                    .as_ref()
                    .map(|index| build_gpu_layout_indexed_from(index, active_root_id));
                (owned_index, res, layout)
            })
            .await
            .map_err(|err| format!("Cleaner preview worker thread panicked: {err}"))?;

        restore_index_after_cleaner(
            &state,
            active_root_id,
            expected_revision,
            returned_index,
            gpu_layout,
        )?;

        let (report, plan) = result?;
        let mut pending = state
            .pending_clean_plan
            .lock()
            .map_err(|_| String::from("Failed to store pending Dry-Run plan."))?;
        *pending = Some(plan);
        Ok(report)
    }

    #[tauri::command]
    async fn execute_clean(
        options: cleaner::ExecuteCleanOptions,
        app: tauri::AppHandle,
    ) -> Result<cleaner::CleanReport, String> {
        let state = app.state::<AppState>();
        let _job = state.index_jobs.lock().await;
        let worker_app = app.clone();
        let plan = {
            let mut pending = state
                .pending_clean_plan
                .lock()
                .map_err(|_| String::from("Failed to acquire pending Dry-Run plan lock."))?;
            let Some(plan) = pending.take() else {
                return Err(String::from(
                    "Run a fresh Dry-Run Preview before confirming cleanup.",
                ));
            };
            plan
        };

        let (active_root_id, expected_revision, mut owned_index) = take_index_for_cleaner(&state)?;

        let (returned_index, result, gpu_layout, layout_root, notification) =
            tauri::async_runtime::spawn_blocking(move || {
                let mut removed = Vec::new();
                let res = cleaner::execute_planned_clean(
                    owned_index.as_mut(),
                    plan,
                    &options,
                    |identity| {
                        removed.push(identity);
                    },
                );
                let state = worker_app.state::<AppState>();
                let mut notification = None;
                let mut layout_root = active_root_id;
                let layout = owned_index.as_mut().map(|index| {
                    if !removed.is_empty() {
                        let changes: Vec<_> = removed
                            .into_iter()
                            .filter(|identity| identity.volume_serial == index.volume_serial)
                            .map(|identity| incremental::UsnChange {
                                frn: identity.file_id,
                                parent_frn: 0,
                                reason: incremental::USN_REASON_FILE_DELETE,
                                attributes: 0,
                                name: String::new(),
                            })
                            .collect();
                        if let Ok(mut work) = state.incremental.lock() {
                            match incremental::apply_changes(index, &mut work.tree, &changes) {
                                Ok(stats) => {
                                    work.removed_in_app
                                        .extend(changes.iter().map(|change| change.frn));
                                    work.checkpoint_dirty |= !stats.changed_nodes.is_empty();
                                }
                                Err(error) => {
                                    work.stale = true;
                                    notification =
                                        Some(IncrementalSyncReport::pending(error, true, index));
                                }
                            }
                        }
                    }
                    if !index
                        .nodes
                        .get(active_root_id)
                        .is_some_and(|node| node.is_in_use() && node.is_dir())
                    {
                        layout_root = mft::NTFS_ROOT_FRN as usize;
                        if notification.is_none() {
                            let mut report =
                                IncrementalSyncReport::pending(String::new(), false, index);
                            report.applied = true;
                            report.returned_to_root = true;
                            notification = Some(report);
                        }
                    }
                    build_gpu_layout_indexed_from(index, layout_root)
                });
                (owned_index, res, layout, layout_root, notification)
            })
            .await
            .map_err(|err| format!("Cleaner execute worker thread panicked: {err}"))?;

        restore_index_after_cleaner(
            &state,
            layout_root,
            expected_revision,
            returned_index,
            gpu_layout,
        )?;
        if let Some(report) = notification {
            let _ = app.emit("incremental-index-update", report);
        }

        if result.is_ok() {
            *state
                .scan_diff
                .lock()
                .map_err(|_| "Scan diff state is unavailable.")? = None;
        }
        result
    }

    #[derive(Debug, Clone, serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct CachedIndexReport {
        volume: String,
        total_files: u64,
        total_dirs: u64,
        total_bytes: u64,
        elapsed_ms: u64,
        saved_unix: i64,
        journal_id: u64,
        journal_next_usn: i64,
        node_count: usize,
    }

    /// Loads a validated index checkpoint so the die renders before any MFT scan.
    #[tauri::command]
    async fn load_cached_index(
        volume: String,
        app: tauri::AppHandle,
    ) -> Result<Option<CachedIndexReport>, String> {
        let state = app.state::<AppState>();
        let _cache = state.cache_writer.lock().await;
        let _job = state.index_jobs.lock().await;
        let worker_app = app.clone();
        type LoadedIndex = (
            mft::VolumeIndex,
            incremental::TreeTotals,
            IndexedGpuLayout,
            i64,
        );
        let loaded =
            tauri::async_runtime::spawn_blocking(move || -> Result<Option<LoadedIndex>, String> {
                let state = worker_app.state::<AppState>();
                let serial = crate::identity::volume_serial_for_root(&volume).ok();
                let staged = {
                    let staged = state
                        .staged_checkpoints
                        .lock()
                        .map_err(|_| "Staged cache checkpoints are unavailable.")?;
                    serial
                        .and_then(|serial| staged.get(&serial))
                        .and_then(|payload| cache::decode_scan_cache(payload).ok())
                };
                let cached = match staged {
                    Some(staged_index)
                        if serial.is_some_and(|serial| {
                            cache::scan_cache_matches(&staged_index, &volume, serial, || {
                                incremental::query_journal(&volume).ok()
                            })
                        }) =>
                    {
                        staged_index
                    }
                    _ => {
                        let Some(cached) = cache::load_scan_cache(&volume)? else {
                            return Ok(None);
                        };
                        cached
                    }
                };
                let layout = build_gpu_layout_indexed(&cached.index);
                let tree = incremental::TreeTotals::new(&cached.index)?;
                Ok(Some((cached.index, tree, layout, cached.saved_unix)))
            })
            .await
            .map_err(|err| format!("Cached index worker thread panicked: {err}"))??;

        let Some((index, tree, (gpu_nodes, node_indices, aggregate_sizes), saved_unix)) = loaded
        else {
            return Ok(None);
        };
        let report = CachedIndexReport {
            volume: index.volume_root.clone(),
            total_files: index.total_files,
            total_dirs: index.total_dirs,
            total_bytes: index.total_bytes,
            elapsed_ms: index.elapsed_ms,
            saved_unix,
            journal_id: index.journal_id,
            journal_next_usn: index.journal_next_usn,
            node_count: index.nodes.len(),
        };

        stage_displaced_index(&app, index.volume_serial).await?;
        let mut volume_index = state
            .volume_index
            .lock()
            .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
        let mut gpu_layout = state
            .gpu_layout
            .lock()
            .map_err(|_| String::from("Failed to acquire GPU layout state lock."))?;
        let revision = gpu_layout.revision.next();
        *volume_index = Some(index);
        *gpu_layout = GpuLayout {
            nodes: Arc::<[GpuNode]>::from(gpu_nodes),
            node_indices: Arc::<[usize]>::from(node_indices),
            aggregate_sizes: Arc::<[u64]>::from(aggregate_sizes),
            active_root_id: mft::NTFS_ROOT_FRN as usize,
            revision,
        };
        drop(gpu_layout);
        drop(volume_index);
        *state
            .last_scan_unix
            .lock()
            .map_err(|_| String::from("Failed to acquire scan timestamp state lock."))? =
            if saved_unix > 0 {
                saved_unix
            } else {
                health::unix_now()
            };
        *state
            .scan_diff
            .lock()
            .map_err(|_| String::from("Failed to acquire scan diff state lock."))? = None;
        reset_incremental_work(&state, tree, false)?;
        Ok(Some(report))
    }

    #[tauri::command]
    async fn list_saved_searches() -> Result<Vec<saved_search::SavedSearch>, String> {
        tauri::async_runtime::spawn_blocking(saved_search::list_saved_searches)
            .await
            .map_err(|err| format!("Saved search worker thread panicked: {err}"))?
    }

    #[tauri::command]
    async fn save_search(
        label: String,
        query: String,
    ) -> Result<saved_search::SavedSearch, String> {
        tauri::async_runtime::spawn_blocking(move || saved_search::save_search(&label, &query))
            .await
            .map_err(|err| format!("Saved search worker thread panicked: {err}"))?
    }

    #[tauri::command]
    async fn delete_saved_search(id: i64) -> Result<usize, String> {
        tauri::async_runtime::spawn_blocking(move || saved_search::delete_saved_search(id))
            .await
            .map_err(|err| format!("Saved search worker thread panicked: {err}"))?
    }

    #[tauri::command]
    async fn get_drive_display_info(volume: String) -> Result<platform::DriveDisplayInfo, String> {
        tauri::async_runtime::spawn_blocking(move || platform::drive_display_info(&volume))
            .await
            .map_err(|err| format!("Drive information worker thread panicked: {err}"))?
    }

    /// Reads live capacity, USN journal health, and the SQLite-backed fill projection.
    #[tauri::command]
    async fn get_volume_health(
        volume: String,
        app: tauri::AppHandle,
    ) -> Result<health::VolumeHealth, String> {
        let (volume, _) = mft::normalize_volume_spec(&volume)?;
        tauri::async_runtime::spawn_blocking(move || -> Result<health::VolumeHealth, String> {
            let state = app.state::<AppState>();
            let index_input = {
                let index = state
                    .volume_index
                    .lock()
                    .map_err(|_| "Volume index is unavailable.")?;
                match index
                    .as_ref()
                    .filter(|index| index.volume_root.eq_ignore_ascii_case(&volume))
                {
                    Some(index) => {
                        let last_scan_unix = *state
                            .last_scan_unix
                            .lock()
                            .map_err(|_| "Scan timestamp is unavailable.")?;
                        Some(health::IndexHealthInput {
                            indexed_bytes: index.total_bytes,
                            total_files: index.total_files,
                            total_dirs: index.total_dirs,
                            scan_elapsed_ms: index.elapsed_ms,
                            journal_id: index.journal_id,
                            journal_next_usn: index.journal_next_usn,
                            last_scan_unix,
                        })
                    }
                    None => None,
                }
            };
            let (total_bytes, free_bytes) = platform::volume_capacity(&volume)?;
            let journal = incremental::query_journal(&volume).ok();
            let samples = health::load_usage_samples(&volume).unwrap_or_default();
            Ok(health::build_volume_health(
                &volume,
                total_bytes,
                free_bytes,
                index_input.as_ref(),
                journal.as_ref(),
                &samples,
                health::unix_now(),
            ))
        })
        .await
        .map_err(|err| format!("Volume health worker thread panicked: {err}"))?
    }

    fn start_volume_forecast(app: tauri::AppHandle) {
        tauri::async_runtime::spawn(async move {
            let interval = Duration::from_secs(health::MIN_SAMPLE_SPACING_SECONDS as u64);
            loop {
                if app.state::<AppState>().exit_phase.load(Ordering::Acquire) != EXIT_RUNNING {
                    break;
                }
                let worker_app = app.clone();
                let result = tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
                    let state = worker_app.state::<AppState>();
                    let volume = state.disk_monitor.lock()
                        .map_err(|_| "Disk monitor state is unavailable.")?
                        .as_ref().map(|monitor| monitor.volume().to_owned());
                    if let Some(volume) = volume {
                        let (total_bytes, free_bytes) = platform::volume_capacity(&volume)?;
                        health::record_usage_sample(&volume, total_bytes, free_bytes)?;
                    }
                    Ok(())
                })
                .await
                .map_err(|error| format!("Volume usage sampling worker failed: {error}"))
                .and_then(|result| result);
                if let Err(error) = result {
                    eprintln!("Failed to record a volume usage sample: {error}");
                }
                tokio::time::sleep(interval).await;
            }
        });
    }

    fn start_background_sync(app: tauri::AppHandle) {
        tauri::async_runtime::spawn(async move {
            let first_tick = tokio::time::Instant::now() + BACKGROUND_SYNC_INTERVAL;
            let mut timer = tokio::time::interval_at(first_tick, BACKGROUND_SYNC_INTERVAL);
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                timer.tick().await;
                if app.state::<AppState>().exit_phase.load(Ordering::Acquire) != EXIT_RUNNING {
                    break;
                }
                if let Err(error) = sync_index_incremental(&app).await {
                    eprintln!("Background index sync failed: {error}");
                }
                if app.state::<AppState>().exit_phase.load(Ordering::Acquire) == EXIT_RUNNING {
                    if let Err(error) = flush_checkpoint(&app).await {
                        eprintln!("Background cache checkpoint failed: {error}");
                    }
                }
            }
        });
    }

    fn start_audit_retention() {
        tauri::async_runtime::spawn(async {
            let mut timer = tokio::time::interval(Duration::from_secs(24 * 60 * 60));
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                timer.tick().await;
                let result = tauri::async_runtime::spawn_blocking(cleaner::maintain_audit_history)
                    .await
                    .map_err(|error| format!("Audit retention worker failed: {error}"))
                    .and_then(|result| result);
                if let Err(error) = result {
                    eprintln!("{error}");
                }
            }
        });
    }

    fn on_app_event(app: &tauri::AppHandle, event: tauri::RunEvent) {
        let state = app.state::<AppState>();
        match event {
            tauri::RunEvent::WindowEvent {
                label,
                event: tauri::WindowEvent::Focused(true),
                ..
            } if label == "main" && state.exit_phase.load(Ordering::Acquire) == EXIT_RUNNING => {
                if !state.focus_sync_pending.swap(true, Ordering::AcqRel) {
                    let app = app.clone();
                    tauri::async_runtime::spawn(async move {
                        let result = sync_index_incremental(&app).await;
                        app.state::<AppState>()
                            .focus_sync_pending
                            .store(false, Ordering::Release);
                        if let Err(error) = result {
                            eprintln!("Focus index sync failed: {error}");
                        }
                    });
                }
            }
            tauri::RunEvent::ExitRequested { code, api, .. }
                if code != Some(tauri::RESTART_EXIT_CODE) =>
            {
                match state.exit_phase.compare_exchange(
                    EXIT_RUNNING,
                    EXIT_FLUSHING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        api.prevent_exit();
                        let app = app.clone();
                        tauri::async_runtime::spawn(async move {
                            if let Err(error) = flush_checkpoint(&app).await {
                                eprintln!("Final cache checkpoint failed: {error}");
                            }
                            app.state::<AppState>()
                                .exit_phase
                                .store(EXIT_READY, Ordering::Release);
                            app.exit(code.unwrap_or(0));
                        });
                    }
                    Err(EXIT_FLUSHING) => api.prevent_exit(),
                    Err(_) => {}
                }
            }
            _ => {}
        }
    }

    pub fn launch() {
        tauri::Builder::default()
            .manage(AppState {
                volume_index: Mutex::new(None),
                index_jobs: tauri::async_runtime::Mutex::new(()),
                cache_writer: tauri::async_runtime::Mutex::new(()),
                staged_checkpoints: Mutex::new(HashMap::new()),
                incremental: Mutex::new(IncrementalWork::default()),
                focus_sync_pending: AtomicBool::new(false),
                last_sync_check: Mutex::new(None),
                exit_phase: AtomicU8::new(EXIT_RUNNING),
                disk_monitor: Mutex::new(None),
                gpu_layout: Mutex::new(GpuLayout {
                    nodes: Arc::from([]),
                    node_indices: Arc::from([]),
                    aggregate_sizes: Arc::from([]),
                    active_root_id: mft::NTFS_ROOT_FRN as usize,
                    revision: LayoutRevision::INITIAL,
                }),
                scan_snapshot: Mutex::new(None),
                scan_diff: Mutex::new(None),
                last_scan_unix: Mutex::new(0),
                pending_clean_plan: Mutex::new(None),
            })
            .invoke_handler(tauri::generate_handler![
                get_ntfs_volumes,
                get_runtime_metadata,
                start_disk_monitor,
                get_disk_telemetry,
                scan_volume,
                set_active_layout_root,
                get_visible_gpu_nodes,
                get_gpu_layout_revision,
                get_visible_gpu_node_metadata,
                preview_clean,
                execute_clean,
                inspect_gpu_node,
                open_node_in_explorer,
                get_audit_history,
                get_audit_issue_items,
                search_volume_index,
                focus_search_result,
                get_scan_diff,
                capture_baseline_snapshot,
                scan_duplicate_candidates,
                hash_duplicate_files,
                get_cleaner_rules,
                save_cleaner_rule_override,
                reset_cleaner_rule_override,
                get_layout_status,
                load_cached_index,
                list_saved_searches,
                save_search,
                delete_saved_search,
                get_volume_health,
                get_drive_display_info
            ])
            .setup(|app| {
                if let Some(window) = app.get_webview_window("main") {
                    if let Err(error) = window.set_title(crate::ipc_types::APP_TITLE) {
                        eprintln!("Failed to set the CoreClean window title: {error}");
                    }
                    if let Err(error) = apply_rounded_window_corners(&window) {
                        eprintln!("{error}");
                    }
                }
                start_background_sync(app.handle().clone());
                start_audit_retention();
                Ok(())
            })
            .build(tauri::generate_context!())
            .unwrap_or_else(|err| {
                panic!("Failed to initialize CoreClean application runtime: {err}");
            })
            .run(on_app_event);
    }
}

/// Launches the CoreClean Tauri v2 desktop application.
#[cfg(not(test))]
pub fn run() {
    app_runtime::launch();
}
