pub mod cleaner;
pub mod cli;
pub mod gpu_layout;
pub mod ipc_types;
pub mod mft;
pub mod platform;

#[cfg(not(test))]
mod app_runtime {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::sync::{Arc, Mutex};

    use crate::gpu_layout::{
        build_gpu_layout_indexed, build_gpu_layout_indexed_from, category_id_for_root_name,
        cull_gpu_node_positions, cull_gpu_nodes, gpu_node_metadata_at_positions, GpuViewport,
    };
    use crate::ipc_types::{gpu_nodes_as_bytes, GpuNode};
    use crate::{cleaner, mft, platform};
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
    }

    pub struct GpuLayout {
        pub nodes: Arc<[GpuNode]>,
        pub node_indices: Arc<[usize]>,
        pub aggregate_sizes: Arc<[u64]>,
        pub active_root_id: usize,
        pub revision: u64,
    }

    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct VisibleGpuNodeMetadata {
        layout_revision: u64,
        indices: Vec<usize>,
        labels: Vec<String>,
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
        let mut volume_index = state
            .volume_index
            .lock()
            .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
        let mut gpu_layout = state
            .gpu_layout
            .lock()
            .map_err(|_| String::from("Failed to acquire GPU layout state lock."))?;
        let revision = gpu_layout.revision.wrapping_add(1);
        *volume_index = Some(index);
        *gpu_layout = GpuLayout {
            nodes: gpu_nodes,
            node_indices,
            aggregate_sizes,
            active_root_id: mft::NTFS_ROOT_FRN as usize,
            revision,
        };

        Ok(summary)
    }

    #[tauri::command]
    async fn set_active_layout_root(
        node_index: usize,
        state: tauri::State<'_, AppState>,
    ) -> Result<String, String> {
        let (mut owned_index, expected_revision) = {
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
            (guard.take(), revision)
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
        if volume_index.is_some() || gpu_layout.revision != expected_revision {
            return Err(String::from(
                "The GPU layout changed during folder navigation. Please retry.",
            ));
        }
        let revision = expected_revision.wrapping_add(1);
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
        let (path, is_directory) = {
            let index = state
                .volume_index
                .lock()
                .map_err(|_| String::from("Failed to acquire volume index state lock."))?;
            let Some(index) = index.as_ref() else {
                return Err(String::from("No NTFS volume is currently indexed."));
            };
            let Some(node) = index.nodes.get(node_index).filter(|node| node.is_in_use()) else {
                return Err(String::from(
                    "The selected map item is no longer available.",
                ));
            };
            (index.build_full_path(node_index), node.is_dir())
        };

        tauri::async_runtime::spawn_blocking(move || {
            platform::open_in_explorer(&path, is_directory)
        })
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
            .revision)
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
                layout_revision,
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
        let (indices, labels) = gpu_node_metadata_at_positions(
            &nodes,
            &node_indices,
            &aggregate_sizes,
            index,
            &visible_positions,
        )?;
        if indices.len() != visible_positions.len() || labels.len() != visible_positions.len() {
            return Err(String::from(
                "GPU metadata buffers do not match the visible node count.",
            ));
        }
        Ok(VisibleGpuNodeMetadata {
            layout_revision,
            indices,
            labels,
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

        let (returned_index, result, gpu_layout) =
            tauri::async_runtime::spawn_blocking(move || {
                let res = cleaner::run_cleaner(owned_index.as_mut(), &options);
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
        if volume_index.is_none() && current_gpu_layout.revision == expected_revision {
            *volume_index = returned_index;
            if let Some((nodes, node_indices, aggregate_sizes)) = gpu_layout {
                *current_gpu_layout = GpuLayout {
                    nodes: Arc::<[GpuNode]>::from(nodes),
                    node_indices: Arc::<[usize]>::from(node_indices),
                    aggregate_sizes: Arc::<[u64]>::from(aggregate_sizes),
                    active_root_id,
                    revision: expected_revision.wrapping_add(1),
                };
            }
        }

        result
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
                    revision: 0,
                }),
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
                get_audit_issue_items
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
