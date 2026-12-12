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
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::sync::{Arc, Mutex};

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
    use tauri::Manager;

    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_ROUND: u32 = 2;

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
        pub gpu_layout: Mutex<GpuLayout>,
        pub disk_monitor: Mutex<Option<platform::DiskMonitor>>,
        /// Baseline snapshot kept for the comparative scan view.
        pub scan_snapshot: Mutex<Option<snapshot::ScanSnapshot>>,
        /// Latest comparison between the baseline snapshot and the live index.
        pub scan_diff: Mutex<Option<Arc<snapshot::DiffState>>>,
        /// Unix timestamp when the active index was produced (full scan or cached load).
        pub last_scan_unix: Mutex<i64>,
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
    fn start_disk_monitor(
        volume: String,
        state: tauri::State<'_, AppState>,
    ) -> Result<platform::DiskTelemetry, String> {
        let mut monitor = state
            .disk_monitor
            .lock()
            .map_err(|_| String::from("Failed to acquire disk monitor state lock."))?;
        if monitor
            .as_ref()
            .is_some_and(|active| active.volume() == volume)
        {
            return monitor
                .as_ref()
                .ok_or_else(|| String::from("Disk monitor became unavailable."))?
                .acknowledge_scan();
        }
        *monitor = Some(platform::DiskMonitor::start(volume)?);
        monitor
            .as_ref()
            .ok_or_else(|| String::from("Disk monitor failed to initialize."))?
            .snapshot()
    }

    #[tauri::command]
    fn get_disk_telemetry(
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
        state: tauri::State<'_, AppState>,
    ) -> Result<mft::ScanSummary, String> {
        let (index, (gpu_nodes, node_indices, aggregate_sizes)) =
            tauri::async_runtime::spawn_blocking(move || -> Result<_, String> {
                let index = mft::scan_ntfs_volume(&volume)?;
                if let Err(error) = cache::save_scan_cache(&index) {
                    eprintln!("Failed to persist the completed NTFS scan cache: {error}");
                }
                let (gpu_nodes, node_indices, aggregate_sizes) = build_gpu_layout_indexed(&index);
                Ok((
                    index,
                    (
                        Arc::<[GpuNode]>::from(gpu_nodes),
                        Arc::<[usize]>::from(node_indices),
                        Arc::<[u64]>::from(aggregate_sizes),
                    ),
                ))
            })
            .await
            .map_err(|err| format!("MFT worker thread panicked: {err}"))??;

        let summary = index.summary(20);

        // Comparative scan view: compare this scan with the stored verified baseline.
        let mut snapshot_guard = state
            .scan_snapshot
            .lock()
            .map_err(|_| String::from("Failed to acquire scan snapshot state lock."))?;
        let comparison = snapshot_guard
            .as_ref()
            .filter(|baseline| baseline.volume_serial == index.volume_serial)
            .map(|baseline| Arc::new(snapshot::compare(baseline, &index)));
        // The first verified scan of a volume becomes the comparison baseline; later scans are
        // compared against it, so the panel always shows "baseline snapshot vs current index".
        let needs_baseline = snapshot_guard
            .as_ref()
            .is_none_or(|baseline| baseline.volume_serial != index.volume_serial);
        let next_baseline = needs_baseline.then(|| snapshot::ScanSnapshot::capture(&index));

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
            *snapshot_guard = Some(baseline);
        }
        *state
            .last_scan_unix
            .lock()
            .map_err(|_| String::from("Failed to acquire scan timestamp state lock."))? =
            health::unix_now();
        *state
            .scan_diff
            .lock()
            .map_err(|_| String::from("Failed to acquire scan diff state lock."))? = comparison;

        Ok(summary)
    }

    #[tauri::command]
    async fn set_active_layout_root(
        node_index: usize,
        state: tauri::State<'_, AppState>,
    ) -> Result<String, String> {
        let (mut owned_index, previous_revision, expected_revision) = {
            let mut guard = state
                .volume_index
                .lock()
                .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
            let Some(index) = guard.as_ref() else {
                return Err(String::from("No NTFS volume is currently indexed."));
            };
            if !index
                .nodes
                .get(node_index)
                .is_some_and(|node| node.is_in_use() && node.is_dir() && !node.is_reparse())
            {
                return Err(String::from(
                    "The selected directory is no longer available.",
                ));
            }
            let revision = state
                .gpu_layout
                .lock()
                .map_err(|_| String::from("Failed to acquire GPU layout state lock."))?
                .revision;
            (guard.take(), revision, revision.next())
        };
        let Some(index) = owned_index.as_ref() else {
            return Err(String::from("No NTFS volume is currently indexed."));
        };
        let path = index.build_full_path(node_index);

        let built_index = owned_index
            .take()
            .ok_or_else(|| String::from("The volume index became unavailable."))?;
        let (returned_index, (nodes, node_indices, aggregate_sizes)) =
            tauri::async_runtime::spawn_blocking(move || {
                let layout = build_gpu_layout_indexed_from(&built_index, node_index);
                (built_index, layout)
            })
            .await
            .map_err(|err| format!("Active folder layout worker thread panicked: {err}"))?;

        let mut volume_index = state
            .volume_index
            .lock()
            .map_err(|_| String::from("Failed to restore volume index state lock."))?;
        let mut gpu_layout = state
            .gpu_layout
            .lock()
            .map_err(|_| String::from("Failed to acquire GPU layout state lock."))?;
        if volume_index.is_some() || !gpu_layout.revision.is_current(previous_revision) {
            return Err(String::from(
                "The GPU layout changed during folder navigation. Please retry.",
            ));
        }
        let revision = expected_revision;
        *volume_index = Some(returned_index);
        *gpu_layout = GpuLayout {
            nodes: Arc::<[GpuNode]>::from(nodes),
            node_indices: Arc::<[usize]>::from(node_indices),
            aggregate_sizes: Arc::<[u64]>::from(aggregate_sizes),
            active_root_id: node_index,
            revision,
        };
        Ok(path)
    }

    #[tauri::command]
    fn inspect_gpu_node(
        node_index: usize,
        state: tauri::State<'_, AppState>,
    ) -> Result<Option<NodeInspection>, String> {
        let index = state
            .volume_index
            .lock()
            .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
        let Some(index) = index.as_ref() else {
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
    }

    #[tauri::command]
    async fn open_node_in_explorer(
        node_index: usize,
        state: tauri::State<'_, AppState>,
    ) -> Result<(), String> {
        let path = {
            let index = state
                .volume_index
                .lock()
                .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
            let Some(index) = index.as_ref() else {
                return Err(String::from("No NTFS volume is currently indexed."));
            };
            if !index
                .nodes
                .get(node_index)
                .is_some_and(|node| node.is_in_use())
            {
                return Err(String::from(
                    "The selected map item is no longer available.",
                ));
            }
            index.build_full_path(node_index)
        };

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
        state: tauri::State<'_, AppState>,
    ) -> Result<VisibleGpuNodeMetadata, String> {
        let viewport = viewport.validate()?;
        let (nodes, node_indices, aggregate_sizes, layout_revision) = {
            let layout = state
                .gpu_layout
                .lock()
                .map_err(|_| String::from("Failed to acquire GPU layout state lock."))?;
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
                layout.revision,
            )
        };
        let layout_for_culling = nodes.clone();
        let visible_positions = tauri::async_runtime::spawn_blocking(move || {
            cull_gpu_node_positions(&layout_for_culling, viewport)
        })
        .await
        .map_err(|err| format!("GPU label worker thread panicked: {err}"))?;
        if visible_positions.is_empty() {
            return Ok(VisibleGpuNodeMetadata {
                layout_revision: layout_revision.value(),
                indices: Vec::new(),
                labels: Vec::new(),
            });
        }
        let index = state
            .volume_index
            .lock()
            .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
        let Some(index) = index.as_ref() else {
            return Err(String::from(
                "GPU metadata is temporarily unavailable while the NTFS index is updating.",
            ));
        };
        let diff_state = state
            .scan_diff
            .lock()
            .map_err(|_| String::from("Failed to acquire scan diff state lock."))?
            .clone();
        let (indices, labels) = gpu_node_metadata_at_positions(
            &nodes,
            &node_indices,
            &aggregate_sizes,
            index,
            diff_state.as_deref().map(|state| &state.index),
            &visible_positions,
        )?;
        validate_visible_metadata(visible_positions.len(), &indices, &labels)?;
        Ok(VisibleGpuNodeMetadata {
            layout_revision: layout_revision.value(),
            indices,
            labels,
        })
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
        requires_full_rescan: bool,
        reason: String,
        created: u64,
        deleted: u64,
        renamed: u64,
        resized: u64,
        replayed_records: usize,
        total_files: u64,
        total_dirs: u64,
        total_bytes: u64,
        next_usn: i64,
        layout_revision: u64,
    }

    impl IncrementalSyncReport {
        fn pending(reason: String, requires_full_rescan: bool, index: &mft::VolumeIndex) -> Self {
            Self {
                applied: false,
                requires_full_rescan,
                reason,
                created: 0,
                deleted: 0,
                renamed: 0,
                resized: 0,
                replayed_records: 0,
                total_files: index.total_files,
                total_dirs: index.total_dirs,
                total_bytes: index.total_bytes,
                next_usn: index.journal_next_usn,
                layout_revision: 0,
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
    fn search_volume_index(
        query: String,
        limit: Option<usize>,
        state: tauri::State<'_, AppState>,
    ) -> Result<search::SearchReport, String> {
        let index = state
            .volume_index
            .lock()
            .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
        let Some(index) = index.as_ref() else {
            return Err(String::from("Index an NTFS volume before searching it."));
        };
        search::search_index(index, &query, limit.unwrap_or(40))
    }

    #[tauri::command]
    async fn focus_search_result(
        node_index: usize,
        state: tauri::State<'_, AppState>,
    ) -> Result<SearchFocusResult, String> {
        let (mut owned_index, previous_revision, next_revision, layout_root_id, path) = {
            let mut guard = state
                .volume_index
                .lock()
                .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
            let Some(index) = guard.as_ref() else {
                return Err(String::from("Index an NTFS volume before searching it."));
            };
            let layout_root_id = search::resolve_layout_root(index, node_index)?;
            let path = index.build_full_path(node_index);
            let revision = state
                .gpu_layout
                .lock()
                .map_err(|_| String::from("Failed to acquire GPU layout state lock."))?
                .revision;
            (
                guard.take(),
                revision,
                revision.next(),
                layout_root_id,
                path,
            )
        };
        let built_index = owned_index
            .take()
            .ok_or_else(|| String::from("The volume index became unavailable."))?;
        let (returned_index, (nodes, node_indices, aggregate_sizes)) =
            tauri::async_runtime::spawn_blocking(move || {
                let layout = build_gpu_layout_indexed_from(&built_index, layout_root_id);
                (built_index, layout)
            })
            .await
            .map_err(|err| format!("Search focus worker thread panicked: {err}"))?;

        let mut volume_index = state
            .volume_index
            .lock()
            .map_err(|_| String::from("Failed to restore volume index state lock."))?;
        let mut gpu_layout = state
            .gpu_layout
            .lock()
            .map_err(|_| String::from("Failed to acquire GPU layout state lock."))?;
        let mut layout_revision = gpu_layout.revision.value();
        if volume_index.is_none() {
            *volume_index = Some(returned_index);
            if gpu_layout.revision.is_current(previous_revision) {
                *gpu_layout = GpuLayout {
                    nodes: Arc::<[GpuNode]>::from(nodes),
                    node_indices: Arc::<[usize]>::from(node_indices),
                    aggregate_sizes: Arc::<[u64]>::from(aggregate_sizes),
                    active_root_id: layout_root_id,
                    revision: next_revision,
                };
                layout_revision = next_revision.value();
            }
        }
        Ok(SearchFocusResult {
            node_index,
            path,
            layout_root_id,
            layout_revision,
        })
    }

    #[tauri::command]
    async fn sync_index_incremental(
        state: tauri::State<'_, AppState>,
    ) -> Result<IncrementalSyncReport, String> {
        let (
            owned_index,
            previous_revision,
            next_revision,
            active_root_id,
            volume_root,
            volume_serial,
            baseline,
        ) = {
            let mut guard = state
                .volume_index
                .lock()
                .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
            let Some(index) = guard.as_ref() else {
                return Err(String::from("No NTFS volume is currently indexed."));
            };
            let volume_root = index.volume_root.clone();
            let volume_serial = index.volume_serial;
            let baseline = incremental::UsnBaseline::from_index(index);
            let layout = state
                .gpu_layout
                .lock()
                .map_err(|_| String::from("Failed to acquire GPU layout state lock."))?;
            (
                guard.take(),
                layout.revision,
                layout.revision.next(),
                layout.active_root_id,
                volume_root,
                volume_serial,
                baseline,
            )
        };

        let (returned_index, result, layout) = tauri::async_runtime::spawn_blocking(move || {
            let mut owned = owned_index;
            let mut layout = None;
            let result = match owned.as_mut() {
                None => Err(String::from("No NTFS volume is currently indexed.")),
                Some(index) => {
                    match incremental::read_changes(&volume_root, volume_serial, baseline) {
                        incremental::UsnSyncOutcome::Unavailable { reason } => {
                            Ok(IncrementalSyncReport::pending(reason, false, index))
                        }
                        incremental::UsnSyncOutcome::Stale { reason } => {
                            Ok(IncrementalSyncReport::pending(reason, true, index))
                        }
                        incremental::UsnSyncOutcome::Applied { next_usn, changes } => {
                            let replayed_records = changes.len();
                            let stats = incremental::apply_changes(index, &changes);
                            index.journal_next_usn = next_usn;
                            let applied_changes =
                                stats.created + stats.deleted + stats.renamed + stats.resized;
                            if applied_changes > 0 {
                                if let Err(error) = cache::save_scan_cache(index) {
                                    eprintln!(
                                        "Failed to persist the incremental scan cache: {error}"
                                    );
                                }
                                layout = Some(build_gpu_layout_indexed_from(index, active_root_id));
                            }
                            Ok(IncrementalSyncReport {
                                applied: true,
                                requires_full_rescan: false,
                                reason: String::from("USN Journal changes applied to the index."),
                                created: stats.created,
                                deleted: stats.deleted,
                                renamed: stats.renamed,
                                resized: stats.resized,
                                replayed_records,
                                total_files: stats.total_files,
                                total_dirs: stats.total_dirs,
                                total_bytes: stats.total_bytes,
                                next_usn,
                                layout_revision: 0,
                            })
                        }
                    }
                }
            };
            (owned, result, layout)
        })
        .await
        .map_err(|err| format!("USN sync worker thread panicked: {err}"))?;

        let mut volume_index = state
            .volume_index
            .lock()
            .map_err(|_| String::from("Failed to restore volume index state lock."))?;
        let mut gpu_layout = state
            .gpu_layout
            .lock()
            .map_err(|_| String::from("Failed to acquire GPU layout state lock."))?;
        if volume_index.is_none() {
            *volume_index = returned_index;
        }
        if let (Some((nodes, node_indices, aggregate_sizes)), true) =
            (layout, gpu_layout.revision.is_current(previous_revision))
        {
            *gpu_layout = GpuLayout {
                nodes: Arc::<[GpuNode]>::from(nodes),
                node_indices: Arc::<[usize]>::from(node_indices),
                aggregate_sizes: Arc::<[u64]>::from(aggregate_sizes),
                active_root_id,
                revision: next_revision,
            };
        }
        let mut report = result?;
        report.layout_revision = gpu_layout.revision.value();
        Ok(report)
    }

    #[tauri::command]
    fn get_scan_diff(
        state: tauri::State<'_, AppState>,
    ) -> Result<Option<snapshot::ScanDiff>, String> {
        let baseline = state
            .scan_snapshot
            .lock()
            .map_err(|_| String::from("Failed to acquire scan snapshot state lock."))?;
        let Some(baseline) = baseline.as_ref() else {
            return Ok(None);
        };
        let index = state
            .volume_index
            .lock()
            .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
        let Some(index) = index.as_ref() else {
            return Err(String::from(
                "Index an NTFS volume before comparing scan snapshots.",
            ));
        };
        if baseline.volume_serial != index.volume_serial {
            return Ok(None);
        }
        let computed = snapshot::compare(baseline, index);
        let summary = computed.summary.clone();
        *state
            .scan_diff
            .lock()
            .map_err(|_| String::from("Failed to acquire scan diff state lock."))? =
            Some(Arc::new(computed));
        Ok(Some(summary))
    }

    #[tauri::command]
    fn capture_baseline_snapshot(
        state: tauri::State<'_, AppState>,
    ) -> Result<SnapshotCapture, String> {
        let capture = {
            let index = state
                .volume_index
                .lock()
                .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
            let Some(index) = index.as_ref() else {
                return Err(String::from(
                    "Index an NTFS volume before capturing a baseline snapshot.",
                ));
            };
            snapshot::ScanSnapshot::capture(index)
        };
        let result = SnapshotCapture {
            captured_unix: capture.captured_unix,
            total_bytes: capture.total_bytes,
            node_count: capture.nodes.len(),
            volume_serial: format!("0x{:08X}", capture.volume_serial),
        };
        *state
            .scan_snapshot
            .lock()
            .map_err(|_| String::from("Failed to acquire scan snapshot state lock."))? =
            Some(capture);
        *state
            .scan_diff
            .lock()
            .map_err(|_| String::from("Failed to acquire scan diff state lock."))? = None;
        Ok(result)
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
    fn scan_duplicate_candidates(
        min_size_bytes: Option<u64>,
        state: tauri::State<'_, AppState>,
    ) -> Result<duplicates::DuplicateCandidateReport, String> {
        let index = state
            .volume_index
            .lock()
            .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
        let Some(index) = index.as_ref() else {
            return Err(String::from(
                "Index an NTFS volume before narrowing duplicate candidates.",
            ));
        };
        Ok(duplicates::scan_candidates(
            index,
            min_size_bytes.unwrap_or(duplicates::DEFAULT_MIN_DUPLICATE_BYTES),
        ))
    }

    /// Hashes pre-narrowed candidates in a worker thread; reporting only, never deletes.
    #[tauri::command]
    async fn hash_duplicate_files(
        min_size_bytes: Option<u64>,
        state: tauri::State<'_, AppState>,
    ) -> Result<duplicates::DuplicateReport, String> {
        let min_size = min_size_bytes.unwrap_or(duplicates::DEFAULT_MIN_DUPLICATE_BYTES);
        let candidates = {
            let index = state
                .volume_index
                .lock()
                .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
            let Some(index) = index.as_ref() else {
                return Err(String::from(
                    "Index an NTFS volume before hashing duplicate candidates.",
                ));
            };
            duplicates::collect_candidate_files(index, min_size)
        };
        tauri::async_runtime::spawn_blocking(move || {
            duplicates::find_duplicates_in(candidates, min_size)
        })
        .await
        .map_err(|err| format!("Duplicate hashing worker thread panicked: {err}"))
    }

    #[tauri::command]
    fn get_cleaner_rules() -> Result<Vec<cleaner::CleanerRuleView>, String> {
        cleaner::list_rule_views(None, None)
    }

    #[tauri::command]
    fn save_cleaner_rule_override(
        entry: rule_overrides::RuleOverride,
    ) -> Result<rule_overrides::RuleOverride, String> {
        rule_overrides::save_override_to(&cleaner::resolve_audit_db_path(None), &entry)
    }

    #[tauri::command]
    fn reset_cleaner_rule_override(rule_id: Option<String>) -> Result<usize, String> {
        rule_overrides::clear_overrides_in(
            &cleaner::resolve_audit_db_path(None),
            rule_id.as_deref(),
        )
    }

    #[tauri::command]
    fn get_layout_status(state: tauri::State<'_, AppState>) -> Result<LayoutStatus, String> {
        let layout = state
            .gpu_layout
            .lock()
            .map_err(|_| String::from("Failed to acquire GPU layout state lock."))?;
        let total_nodes = state
            .volume_index
            .lock()
            .ok()
            .and_then(|index| index.as_ref().map(|index| index.nodes.len()))
            .unwrap_or(0);
        let scratch_bytes = layout_scratch_bytes(total_nodes, total_nodes.saturating_sub(1));
        let flat = scratch_bytes > MAX_LAYOUT_SCRATCH_BYTES;
        let simplified = total_nodes > MAX_LAYOUT_NODES || flat;
        Ok(LayoutStatus {
            layout_revision: layout.revision.value(),
            total_nodes,
            emitted_nodes: layout.nodes.len(),
            scratch_bytes,
            scratch_budget_bytes: MAX_LAYOUT_SCRATCH_BYTES,
            node_budget: MAX_LAYOUT_NODES,
            label_budget_bytes: MAX_VISIBLE_LABEL_BYTES,
            simplified,
            flat,
        })
    }

    #[tauri::command]
    async fn preview_or_clean(
        options: cleaner::CleanOptions,
        state: tauri::State<'_, AppState>,
    ) -> Result<cleaner::CleanReport, String> {
        let (active_root_id, expected_revision, mut owned_index) = {
            let mut volume_index = state
                .volume_index
                .lock()
                .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
            let gpu_layout = state
                .gpu_layout
                .lock()
                .map_err(|_| String::from("Failed to acquire GPU layout state lock."))?;
            (
                gpu_layout.active_root_id,
                gpu_layout.revision,
                volume_index.take(),
            )
        };
        let next_revision = expected_revision.next();

        let (returned_index, result, gpu_layout) =
            tauri::async_runtime::spawn_blocking(move || {
                let res = cleaner::run_cleaner(owned_index.as_mut(), &options);
                if options.execute {
                    if let Some(index) = owned_index.as_ref() {
                        if let Err(error) = cache::save_scan_cache(index) {
                            eprintln!("Failed to persist the post-clean scan cache: {error}");
                        }
                    }
                }
                let layout = owned_index
                    .as_ref()
                    .map(|index| build_gpu_layout_indexed_from(index, active_root_id));
                (owned_index, res, layout)
            })
            .await
            .map_err(|err| format!("Cleaner worker thread panicked: {err}"))?;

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

    /// Loads a validated on-disk index cache so the die renders before any MFT scan.
    #[tauri::command]
    async fn load_cached_index(
        volume: String,
        state: tauri::State<'_, AppState>,
    ) -> Result<Option<CachedIndexReport>, String> {
        type LoadedIndex = (mft::VolumeIndex, (Vec<GpuNode>, Vec<usize>, Vec<u64>), i64);
        let loaded =
            tauri::async_runtime::spawn_blocking(move || -> Result<Option<LoadedIndex>, String> {
                let Some(cached) = cache::load_scan_cache(&volume)? else {
                    return Ok(None);
                };
                let layout = build_gpu_layout_indexed(&cached.index);
                Ok(Some((cached.index, layout, cached.saved_unix)))
            })
            .await
            .map_err(|err| format!("Cached index worker thread panicked: {err}"))??;

        let Some((index, (gpu_nodes, node_indices, aggregate_sizes), saved_unix)) = loaded else {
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
        state: tauri::State<'_, AppState>,
    ) -> Result<health::VolumeHealth, String> {
        let index_input = {
            let index_guard = state
                .volume_index
                .lock()
                .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
            match index_guard
                .as_ref()
                .filter(|index| index.volume_root.eq_ignore_ascii_case(&volume))
            {
                Some(index) => {
                    let last_scan_unix = *state.last_scan_unix.lock().map_err(|_| {
                        String::from("Failed to acquire scan timestamp state lock.")
                    })?;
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

        tauri::async_runtime::spawn_blocking(move || -> Result<health::VolumeHealth, String> {
            let (total_bytes, free_bytes) = platform::volume_capacity(&volume)?;
            let journal = incremental::query_journal(&volume).ok();
            if let Err(error) = health::record_usage_sample(&volume, total_bytes, free_bytes) {
                eprintln!("Failed to record the volume usage sample: {error}");
            }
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

    pub fn launch() {
        tauri::Builder::default()
            .manage(AppState {
                volume_index: Mutex::new(None),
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
                preview_or_clean,
                inspect_gpu_node,
                open_node_in_explorer,
                get_audit_history,
                get_audit_issue_items,
                search_volume_index,
                focus_search_result,
                sync_index_incremental,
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
                    if let Err(error) = apply_rounded_window_corners(&window) {
                        eprintln!("{error}");
                    }
                }
                Ok(())
            })
            .run(tauri::generate_context!())
            .unwrap_or_else(|err| {
                panic!("Failed to run CoreClean application runtime: {err}");
            });
    }
}

/// Launches the CoreClean Tauri v2 desktop application.
#[cfg(not(test))]
pub fn run() {
    app_runtime::launch();
}
