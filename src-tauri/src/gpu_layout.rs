use std::collections::VecDeque;

use serde::Deserialize;

use crate::ipc_contract::{VisibleNodeLabel, VISIBLE_AGGREGATE_LABEL_NAME};
use crate::ipc_types::GpuNode;
use crate::mft::{
    FileNode, VolumeIndex, NODE_FLAG_DIR, NODE_FLAG_JUNK, NODE_FLAG_REPARSE, NTFS_ROOT_FRN,
};
use crate::snapshot::diff_kind_name;

pub const MAX_VISIBLE_GPU_NODES: usize = 20_000;
const MAX_DETAILED_CHILDREN: usize = 384;
const MIN_DETAILED_CHILD_FRACTION: f64 = 0.005;
const GPU_FLAG_DIRECTORY: f32 = 4.0;
pub const GPU_FLAG_MICRO_AGGREGATE: f32 = 16.0;
const GPU_FLAG_CONTAINER: f32 = 64.0;
const GPU_FLAG_WIN32_PROTECTED: f32 = 128.0;
const GPU_FLAG_WIN32_LOCK_TARGET: f32 = 256.0;
const GPU_FLAG_LARGE_FILE_GLOW: f32 = 512.0;
const GPU_FLAG_CRITICAL_PACKAGE: f32 = 1024.0;
const GPU_FLAG_PACKAGE: f32 = 2048.0;
const ROOT_LAYOUT_DEPTH: f32 = 0.0;
const GPU_HIERARCHY_DEPTH_STEP: f32 = 1.0;
const DIE_CONTENT_LEFT: f32 = 0.08;
const DIE_CONTENT_TOP: f32 = 0.15;
const DIE_CONTENT_WIDTH: f32 = 0.84;
const DIE_CONTENT_HEIGHT: f32 = 0.70;

/// Hard cap on the instances one layout build may emit.
pub const MAX_LAYOUT_NODES: usize = 200_000;
/// Hard cap on the transient child-index scratch memory of one layout build (32 MiB).
pub const MAX_LAYOUT_SCRATCH_BYTES: usize = 32 * 1024 * 1024;
/// Hard cap on the total encoded label payload of one visible-node response (2 MiB).
pub const MAX_VISIBLE_LABEL_BYTES: usize = 2 * 1024 * 1024;
/// Blocks kept by the bounded flat layout used when a volume exceeds the scratch budget.
pub const FLAT_LAYOUT_TOP_NODES: usize = 4_096;
/// Characters of the path tail kept when the label budget forces a shorter path.
const LABEL_PATH_TAIL_CHARS: usize = 56;

/// Measured footprint and simplification state of one layout build.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LayoutStats {
    pub emitted_nodes: usize,
    pub omitted_nodes: usize,
    pub scratch_bytes: usize,
    pub simplified: bool,
    pub flat: bool,
}

/// Analytic scratch footprint of the child index for `node_count` nodes and `edges` child edges.
#[must_use]
pub fn layout_scratch_bytes(node_count: usize, edges: usize) -> usize {
    node_count
        .saturating_mul(12)
        .saturating_add(node_count.saturating_add(1).saturating_mul(4))
        .saturating_add(edges.saturating_mul(4))
        .saturating_add(node_count.div_ceil(64).saturating_mul(8))
}

/// Child detail thresholds; they tighten as volumes grow so the emitted block count stays bounded.
#[derive(Clone, Copy)]
struct DetailBudget {
    max_children: usize,
    min_fraction: f64,
}

impl DetailBudget {
    fn for_index(node_count: usize) -> Self {
        if node_count > 400_000 {
            Self {
                max_children: 64,
                min_fraction: 0.02,
            }
        } else if node_count > 150_000 {
            Self {
                max_children: 128,
                min_fraction: 0.01,
            }
        } else {
            Self {
                max_children: MAX_DETAILED_CHILDREN,
                min_fraction: MIN_DETAILED_CHILD_FRACTION,
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct GpuViewport {
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
    pub zoom: f32,
    pub viewport_width: f32,
    pub viewport_height: f32,
}

impl GpuViewport {
    pub fn validate(self) -> Result<Self, String> {
        let values = [
            self.left,
            self.top,
            self.right,
            self.bottom,
            self.zoom,
            self.viewport_width,
            self.viewport_height,
        ];
        if values.iter().any(|value| !value.is_finite())
            || self.left >= self.right
            || self.top >= self.bottom
            || self.zoom <= 0.0
            || self.viewport_width <= 0.0
            || self.viewport_height <= 0.0
        {
            return Err(String::from("Invalid GPU viewport bounds or dimensions."));
        }
        Ok(self)
    }
}

#[derive(Clone, Copy)]
struct LayoutTask {
    node_idx: usize,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    depth: f32,
    category_id: f32,
    aggregate_bytes: u64,
    aggregate_is_junk: bool,
    aggregate_has_large_file_glow: bool,
    aggregate_is_critical_package: bool,
    aggregate_is_package: bool,
}

/// Produces a deterministic slice-and-dice layout in normalized world coordinates.
#[must_use]
pub fn build_gpu_layout(index: &VolumeIndex) -> Vec<GpuNode> {
    build_gpu_layout_indexed(index).0
}

/// Produces the GPU layout and a geometry lookup for resolving hovered instances.
#[must_use]
pub fn build_gpu_layout_indexed(index: &VolumeIndex) -> (Vec<GpuNode>, Vec<usize>, Vec<u64>) {
    build_gpu_layout_indexed_from(index, NTFS_ROOT_FRN as usize)
}

/// Produces a full-canvas layout containing only the selected directory subtree.
#[must_use]
pub fn build_gpu_layout_indexed_from(
    index: &VolumeIndex,
    active_root_id: usize,
) -> (Vec<GpuNode>, Vec<usize>, Vec<u64>) {
    let (layout, node_indices, aggregate_sizes, _) =
        build_gpu_layout_with_stats(index, active_root_id);
    (layout, node_indices, aggregate_sizes)
}

/// Produces the same layout plus its measured footprint and simplification state.
#[must_use]
pub fn build_gpu_layout_with_stats(
    index: &VolumeIndex,
    active_root_id: usize,
) -> (Vec<GpuNode>, Vec<usize>, Vec<u64>, LayoutStats) {
    let nodes = &index.nodes;
    let len = nodes.len();
    if active_root_id >= len
        || !nodes[active_root_id].is_in_use()
        || !nodes[active_root_id].is_dir()
        || nodes[active_root_id].is_reparse()
    {
        return (Vec::new(), Vec::new(), Vec::new(), LayoutStats::default());
    }

    let scratch_bytes = layout_scratch_bytes(len, len.saturating_sub(1));
    if scratch_bytes > MAX_LAYOUT_SCRATCH_BYTES {
        return build_flat_layout(index, active_root_id, scratch_bytes);
    }

    let mut child_index = ChildIndex::new(nodes);

    let mut sort_queue = VecDeque::from([active_root_id]);
    let mut sorted_parents = vec![0u64; len.div_ceil(64)];
    while let Some(parent) = sort_queue.pop_front() {
        if parent >= len || bit_is_set(&sorted_parents, parent) {
            continue;
        }
        bit_set(&mut sorted_parents, parent);
        child_index.sort_children(parent, nodes);
        for &child_idx in child_index.children(parent) {
            let child = &nodes[child_idx as usize];
            if child.is_dir() && !child.is_reparse() {
                sort_queue.push_back(child_idx as usize);
            }
        }
    }

    let detail = DetailBudget::for_index(len);
    let root_children = child_index.children(active_root_id);
    let root_weight = visible_child_weight(root_children, nodes);
    if root_weight == 0 {
        return (
            Vec::new(),
            Vec::new(),
            Vec::new(),
            LayoutStats {
                scratch_bytes,
                ..LayoutStats::default()
            },
        );
    }

    let mut queue = VecDeque::with_capacity(root_children.len().min(4096));
    let root_category = category_id_for_node(index, active_root_id);
    append_child_tasks(
        &mut queue,
        root_children,
        nodes,
        LayoutTask {
            node_idx: active_root_id,
            x: 0.0,
            y: 0.0,
            w: 1.0,
            h: 1.0,
            depth: ROOT_LAYOUT_DEPTH,
            category_id: root_category,
            aggregate_bytes: 0,
            aggregate_is_junk: false,
            aggregate_has_large_file_glow: false,
            aggregate_is_critical_package: false,
            aggregate_is_package: false,
        },
        root_weight,
        index,
        detail,
    );

    let capacity = len.min(MAX_LAYOUT_NODES);
    let mut layout = Vec::with_capacity(capacity);
    let mut node_indices = Vec::with_capacity(capacity);
    let mut aggregate_sizes = Vec::with_capacity(capacity);
    let total_bytes = index.total_bytes.max(1);
    let mut omitted_nodes = 0usize;
    while let Some(task) = queue.pop_front() {
        if task.w <= 0.0 || task.h <= 0.0 {
            continue;
        }
        if layout.len() >= MAX_LAYOUT_NODES {
            omitted_nodes += 1;
            continue;
        }
        let node = nodes[task.node_idx];
        let node_children =
            if task.aggregate_bytes == 0 && node.is_dir() && node.flags & NODE_FLAG_REPARSE == 0 {
                child_index.children(task.node_idx)
            } else {
                &[]
            };
        let child_weight = if node_children.is_empty() {
            0
        } else {
            visible_child_weight(node_children, nodes)
        };
        layout.push(task_to_gpu_node(
            task,
            node,
            total_bytes,
            child_weight > 0,
            index,
        ));
        node_indices.push(task.node_idx);
        aggregate_sizes.push(task.aggregate_bytes);

        if child_weight > 0 {
            append_child_tasks(
                &mut queue,
                node_children,
                nodes,
                task,
                child_weight,
                index,
                detail,
            );
        }
    }
    let stats = LayoutStats {
        emitted_nodes: layout.len(),
        omitted_nodes,
        scratch_bytes,
        simplified: omitted_nodes > 0,
        flat: false,
    };
    (layout, node_indices, aggregate_sizes, stats)
}

/// Builds one GPU instance from a laid-out task, preserving the die flag contract.
fn task_to_gpu_node(
    task: LayoutTask,
    node: FileNode,
    total_bytes: u64,
    has_container_children: bool,
    index: &VolumeIndex,
) -> GpuNode {
    let mut flags = 0.0;
    let is_junk = if task.aggregate_bytes > 0 {
        task.aggregate_is_junk
    } else {
        node.flags & NODE_FLAG_JUNK != 0
    };
    if is_junk {
        flags += 1.0;
    }
    if task.aggregate_bytes == 0 && node.flags & NODE_FLAG_DIR != 0 {
        flags += GPU_FLAG_DIRECTORY;
    }
    if task.aggregate_bytes > 0 {
        flags += GPU_FLAG_MICRO_AGGREGATE;
        if task.aggregate_has_large_file_glow {
            flags += GPU_FLAG_LARGE_FILE_GLOW;
        }
        if task.aggregate_is_critical_package {
            flags += GPU_FLAG_CRITICAL_PACKAGE;
        }
        if task.aggregate_is_package {
            flags += GPU_FLAG_PACKAGE;
        }
    } else if !node.is_dir() {
        let name = index.node_name(task.node_idx);
        if is_large_media_glow(index, task.node_idx) {
            flags += GPU_FLAG_LARGE_FILE_GLOW;
        }
        if is_critical_package(name, node.size) {
            flags += GPU_FLAG_CRITICAL_PACKAGE;
        }
        if is_package_file(name, node.size) {
            flags += GPU_FLAG_PACKAGE;
        }
    }
    if has_container_children {
        flags += GPU_FLAG_CONTAINER;
    }
    let win32_protected = is_win32_protected_node(index, task.node_idx);
    if win32_protected {
        flags += GPU_FLAG_WIN32_PROTECTED;
    }
    if task.aggregate_bytes == 0 && is_win32_lock_target_node(index, task.node_idx) {
        flags += GPU_FLAG_WIN32_LOCK_TARGET;
    }
    let visible_size = if task.aggregate_bytes > 0 {
        task.aggregate_bytes
    } else {
        node.size
    };
    GpuNode {
        x: task.x,
        y: task.y,
        w: task.w,
        h: task.h,
        depth: task.depth,
        category_id: task.category_id,
        flags,
        heat: ((visible_size as f64 / total_bytes.max(1) as f64).sqrt() as f32).clamp(0.0, 1.0),
    }
}

/// Bounded fallback for volumes above the scratch budget: a flat top-K die with one remainder cell.
#[must_use]
fn build_flat_layout(
    index: &VolumeIndex,
    active_root_id: usize,
    scratch_bytes: usize,
) -> (Vec<GpuNode>, Vec<usize>, Vec<u64>, LayoutStats) {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;

    let nodes = &index.nodes;
    let mut heap: BinaryHeap<Reverse<(u64, u32)>> =
        BinaryHeap::with_capacity(FLAT_LAYOUT_TOP_NODES + 1);
    let mut subtree_bytes = 0u64;
    for (idx, node) in nodes.iter().enumerate() {
        if idx == active_root_id || !node.is_in_use() || node.size == 0 {
            continue;
        }
        if !is_descendant(nodes, idx, active_root_id) {
            continue;
        }
        subtree_bytes = subtree_bytes.saturating_add(node.size);
        let Ok(node_idx) = u32::try_from(idx) else {
            continue;
        };
        heap.push(Reverse((node.size, node_idx)));
        if heap.len() > FLAT_LAYOUT_TOP_NODES {
            heap.pop();
        }
    }
    if subtree_bytes == 0 {
        return (
            Vec::new(),
            Vec::new(),
            Vec::new(),
            LayoutStats {
                scratch_bytes,
                simplified: true,
                flat: true,
                ..LayoutStats::default()
            },
        );
    }

    let mut items: Vec<LayoutTask> = Vec::with_capacity(heap.len() + 1);
    let mut top_bytes = 0u64;
    for Reverse((size, node_idx)) in heap {
        let node_idx = node_idx as usize;
        top_bytes = top_bytes.saturating_add(size);
        items.push(LayoutTask {
            node_idx,
            x: 0.0,
            y: 0.0,
            w: 0.0,
            h: 0.0,
            depth: GPU_HIERARCHY_DEPTH_STEP,
            category_id: category_id_for_node(index, node_idx),
            aggregate_bytes: 0,
            aggregate_is_junk: false,
            aggregate_has_large_file_glow: false,
            aggregate_is_critical_package: false,
            aggregate_is_package: false,
        });
    }
    let remainder = subtree_bytes.saturating_sub(top_bytes);
    if remainder > 0 {
        items.push(LayoutTask {
            node_idx: active_root_id,
            x: 0.0,
            y: 0.0,
            w: 0.0,
            h: 0.0,
            depth: GPU_HIERARCHY_DEPTH_STEP,
            category_id: category_id_for_node(index, active_root_id),
            aggregate_bytes: remainder,
            aggregate_is_junk: false,
            aggregate_has_large_file_glow: false,
            aggregate_is_critical_package: false,
            aggregate_is_package: false,
        });
    }

    let mut queue = VecDeque::new();
    append_weighted_tasks(
        &mut queue,
        items,
        nodes,
        DIE_CONTENT_LEFT,
        DIE_CONTENT_TOP,
        DIE_CONTENT_WIDTH,
        DIE_CONTENT_HEIGHT,
    );
    let total_bytes = index.total_bytes.max(1);
    let mut layout = Vec::with_capacity(queue.len());
    let mut node_indices = Vec::with_capacity(queue.len());
    let mut aggregate_sizes = Vec::with_capacity(queue.len());
    for task in queue {
        layout.push(task_to_gpu_node(
            task,
            nodes[task.node_idx],
            total_bytes,
            false,
            index,
        ));
        node_indices.push(task.node_idx);
        aggregate_sizes.push(task.aggregate_bytes);
    }
    let stats = LayoutStats {
        emitted_nodes: layout.len(),
        omitted_nodes: 0,
        scratch_bytes,
        simplified: true,
        flat: true,
    };
    (layout, node_indices, aggregate_sizes, stats)
}

/// Walks parent links (bounded) to test whether `idx` lives under `ancestor`.
fn is_descendant(nodes: &[FileNode], mut idx: usize, ancestor: usize) -> bool {
    for _ in 0..256 {
        let Some(node) = nodes.get(idx) else {
            return false;
        };
        let parent = node.parent_frn as usize;
        if parent == idx || parent >= nodes.len() {
            return false;
        }
        if parent == ancestor {
            return true;
        }
        idx = parent;
    }
    false
}

fn bit_is_set(words: &[u64], index: usize) -> bool {
    words
        .get(index / 64)
        .is_some_and(|word| word & (1u64 << (index % 64)) != 0)
}

fn bit_set(words: &mut [u64], index: usize) {
    if let Some(word) = words.get_mut(index / 64) {
        *word |= 1u64 << (index % 64);
    }
}

/// Compact child index: `u32` offsets and edges keep the transient footprint at 4 bytes per entry.
struct ChildIndex {
    offsets: Vec<u32>,
    children: Vec<u32>,
}

impl ChildIndex {
    fn new(nodes: &[FileNode]) -> Self {
        let len = nodes.len();
        let mut child_counts = vec![0u32; len];
        for (idx, node) in nodes.iter().enumerate() {
            if idx == NTFS_ROOT_FRN as usize || !node.is_in_use() {
                continue;
            }
            let parent = node.parent_frn as usize;
            if parent < len
                && parent != idx
                && nodes[parent].is_in_use()
                && nodes[parent].is_dir()
                && !nodes[parent].is_reparse()
            {
                child_counts[parent] = child_counts[parent].saturating_add(1);
            }
        }

        let mut offsets = vec![0u32; len + 1];
        for idx in 0..len {
            offsets[idx + 1] = offsets[idx].saturating_add(child_counts[idx]);
        }
        let edge_count = usize::try_from(offsets[len]).unwrap_or(usize::MAX);
        let mut children = vec![0u32; edge_count];
        let mut write_cursor = offsets[..len].to_vec();
        for (idx, node) in nodes.iter().enumerate() {
            if idx == NTFS_ROOT_FRN as usize || !node.is_in_use() {
                continue;
            }
            let parent = node.parent_frn as usize;
            if parent < len
                && parent != idx
                && nodes[parent].is_in_use()
                && nodes[parent].is_dir()
                && !nodes[parent].is_reparse()
            {
                let slot = usize::try_from(write_cursor[parent]).unwrap_or(usize::MAX);
                if let Some(target) = children.get_mut(slot) {
                    *target = u32::try_from(idx).unwrap_or(u32::MAX);
                }
                write_cursor[parent] = write_cursor[parent].saturating_add(1);
            }
        }

        Self { offsets, children }
    }

    fn range(&self, parent: usize) -> std::ops::Range<usize> {
        let start = self
            .offsets
            .get(parent)
            .copied()
            .map_or(0, |value| value as usize);
        let end = self
            .offsets
            .get(parent + 1)
            .copied()
            .map_or(start, |value| value as usize);
        start..end.max(start)
    }

    fn children(&self, parent: usize) -> &[u32] {
        let range = self.range(parent);
        &self.children[range]
    }

    fn sort_children(&mut self, parent: usize, nodes: &[FileNode]) {
        let range = self.range(parent);
        self.children[range].sort_unstable_by(|left, right| {
            nodes[*right as usize]
                .size
                .cmp(&nodes[*left as usize].size)
                .then_with(|| left.cmp(right))
        });
    }
}

/// Shortens a path to its tail so one label can never exhaust the response budget.
#[must_use]
fn shorten_path(path: &str, tail_chars: usize) -> String {
    if path.chars().count() <= tail_chars {
        return path.to_string();
    }
    let mut tail: Vec<char> = path.chars().rev().take(tail_chars).collect();
    tail.reverse();
    let mut shortened = String::with_capacity(tail.len() * 3 + 3);
    shortened.push_str("..\\");
    shortened.extend(tail);
    shortened
}

/// Returns the category id (`0` System, `1` Applications, `2` User Data, `3` Media).
#[must_use]
pub fn category_id_for_node(index: &VolumeIndex, node_idx: usize) -> f32 {
    if let Some(node) = index.nodes.get(node_idx) {
        if !node.is_dir()
            && media_size_threshold_mb(index.node_name(node_idx))
                .is_some_and(|threshold_mb| node.size > threshold_mb * 1_000_000)
            && !is_win32_protected_node(index, node_idx)
            && !is_under_windows_directory(index, node_idx)
        {
            return 3.0;
        }
    }

    let mut cursor = node_idx;
    let mut guard = 0usize;
    while cursor != NTFS_ROOT_FRN as usize && guard < 256 {
        let Some(node) = index.nodes.get(cursor) else {
            return 2.0;
        };
        let parent = node.parent_frn as usize;
        if parent == cursor || parent >= index.nodes.len() {
            return 2.0;
        }
        if parent == NTFS_ROOT_FRN as usize {
            return category_id_for_root_name(index.node_name(cursor));
        }
        cursor = parent;
        guard += 1;
    }
    2.0
}

fn is_under_windows_directory(index: &VolumeIndex, node_idx: usize) -> bool {
    let path = index.build_full_path(node_idx);
    let windows_prefix = r"C:\Windows\";
    path.get(..windows_prefix.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(windows_prefix))
}

fn media_size_threshold_mb(name: &str) -> Option<u64> {
    let extension = name.rsplit_once('.')?.1;
    let threshold = match extension.to_ascii_lowercase().as_str() {
        "wav" | "aif" | "aiff" | "flac" | "alac" => 45,
        "m4a" | "mp3" | "ogg" | "opus" | "wma" | "aac" => 20,
        "avi" | "mts" | "m2ts" | "mov" => 1000,
        "vob" | "mpg" | "mpeg" | "mkv" => 500,
        "wmv" | "ts" | "asf" => 150,
        "mp4" | "m4v" | "flv" => 30,
        "webm" | "ogv" | "3gp" => 15,
        "psb" => 500,
        "psd" | "ai" => 40,
        "bmp" | "tiff" | "tif" | "dib" | "exr" | "hdr" | "eps" | "cr2" | "nef" | "arw"
        | "dng" | "tga" | "png" | "gif" => 10,
        "jpg" | "jpeg" | "heic" => 7,
        "svg" | "webp" | "heif" | "avif" => 5,
        "lrcat" => 250,
        "mogrt" | "dn" | "xd" => 100,
        "prproj" | "aep" | "aepx" | "sesx" | "indd" | "fla" => 50,
        "aet" | "idml" | "prel" => 25,
        "pdf" | "pptx" | "doc" | "ppt" | "docx" | "xls" | "xlsx" | "xlxs" => 8,
        "pak" | "paks" | "forge" | "pkg" => 700,
        "cas" | "idx" => 900,
        "iso" | "vhd" | "vhdx" | "vmdk" | "raw" => 1000,
        "dmg" => 500,
        "rar" | "zip" | "7z" => 150,
        "exe"
            if name.to_ascii_lowercase().contains("setup")
                || name.to_ascii_lowercase().contains("installer") =>
        {
            1
        }
        _ => return None,
    };
    Some(threshold)
}

fn package_extension(name: &str) -> Option<&str> {
    name.rsplit_once('.').map(|(_, extension)| extension)
}

fn is_critical_package(name: &str, size: u64) -> bool {
    package_extension(name).is_some_and(|extension| {
        matches!(
            extension.to_ascii_lowercase().as_str(),
            "forge" | "pkg" | "pak" | "paks" | "cas" | "idx" | "rpf"
        ) && size > 900_000_000
    })
}

fn is_package_file(name: &str, size: u64) -> bool {
    is_critical_package(name, size)
        || package_extension(name).is_some_and(|extension| {
            matches!(extension.to_ascii_lowercase().as_str(), "forge" | "pkg" | "pak" | "paks")
                && size > 700_000_000
        })
}

fn is_large_media_glow(index: &VolumeIndex, node_idx: usize) -> bool {
    let node = &index.nodes[node_idx];
    let name = index.node_name(node_idx);
    match large_file_glow_threshold_mb(name) {
        Some(threshold_mb) => node.size > threshold_mb * 1_000_000,
        None => node.size > 10_000_000_000 && category_id_for_node(index, node_idx) == 3.0,
    }
}

fn large_file_glow_threshold_mb(name: &str) -> Option<u64> {
    let extension = name.rsplit_once('.')?.1;
    match extension.to_ascii_lowercase().as_str() {
        "mp3" => Some(30),
        "avi" | "mov" => Some(2000),
        "mkv" | "rar" | "zip" | "7z" => Some(1200),
        "wmv" => Some(1000),
        "mp4" => Some(600),
        "psd" | "ai" => Some(150),
        "png" => Some(30),
        "jpg" | "jpeg" | "heic" => Some(15),
        "iso" => Some(3000),
        _ => None,
    }
}

fn visible_child_weight(children: &[u32], nodes: &[FileNode]) -> u64 {
    children
        .iter()
        .map(|&idx| nodes[idx as usize].size)
        .filter(|&size| size > 0)
        .fold(0u64, u64::saturating_add)
}

fn append_child_tasks(
    queue: &mut VecDeque<LayoutTask>,
    children: &[u32],
    nodes: &[FileNode],
    parent: LayoutTask,
    total_weight: u64,
    index: &VolumeIndex,
    detail: DetailBudget,
) {
    if parent.depth == 0.0 {
        append_die_child_tasks(queue, children, nodes, parent, total_weight, index, detail);
        return;
    }

    let horizontal_inset = (parent.w * 0.012).min(0.006);
    let header_height = (parent.h * 0.06).min(0.05);
    let bottom_inset = (parent.h * 0.01).min(0.004);
    let parent_x = parent.x + horizontal_inset;
    let parent_y = parent.y + header_height;
    let parent_w = parent.w - horizontal_inset * 2.0;
    let parent_h = parent.h - header_height - bottom_inset;
    if parent_w <= 0.002 || parent_h <= 0.002 {
        return;
    }

    let mut detailed_files = 0usize;
    let mut detailed_directories = 0usize;
    let mut aggregate_bytes = [0u64; 64];
    for &idx in children.iter().filter(|&&idx| nodes[idx as usize].size > 0) {
        let node = &nodes[idx as usize];
        if node.is_dir() {
            detailed_directories += 1;
            continue;
        }
        let fraction = node.size as f64 / total_weight as f64;
        if detailed_files < detail.max_children && fraction >= detail.min_fraction {
            detailed_files += 1;
        } else {
            let node_idx = idx as usize;
            let name = index.node_name(node_idx);
            let has_glow = is_large_media_glow(index, node_idx);
            let is_critical = is_critical_package(name, node.size);
            let is_package = is_package_file(name, node.size);
            let group = category_id_for_node(index, node_idx) as usize * 16
                + usize::from(node.flags & NODE_FLAG_JUNK != 0) * 8
                + usize::from(has_glow) * 4
                + usize::from(is_critical) * 2
                + usize::from(is_package);
            aggregate_bytes[group] = aggregate_bytes[group].saturating_add(node.size);
        }
    }

    let mut items = Vec::with_capacity(detailed_files + detailed_directories + 2);
    let mut detailed_files_left = detailed_files;
    for idx in children
        .iter()
        .copied()
        .filter(|&idx| nodes[idx as usize].size > 0)
    {
        let node = nodes[idx as usize];
        let is_detailed_file = !node.is_dir()
            && detailed_files_left > 0
            && node.size as f64 / total_weight as f64 >= detail.min_fraction;
        if !node.is_dir() && !is_detailed_file {
            continue;
        }
        if is_detailed_file {
            detailed_files_left -= 1;
        }
        let node_idx = idx as usize;
        let category_id = category_id_for_node(index, node_idx);
        items.push(LayoutTask {
            node_idx,
            x: 0.0,
            y: 0.0,
            w: 0.0,
            h: 0.0,
            depth: parent.depth + GPU_HIERARCHY_DEPTH_STEP,
            category_id,
            aggregate_bytes: 0,
            aggregate_is_junk: false,
            aggregate_has_large_file_glow: false,
            aggregate_is_critical_package: false,
            aggregate_is_package: false,
        });
    }
    for (group, &bytes) in aggregate_bytes.iter().enumerate() {
        if bytes == 0 {
            continue;
        }
        items.push(LayoutTask {
            node_idx: parent.node_idx,
            x: 0.0,
            y: 0.0,
            w: 0.0,
            h: 0.0,
            depth: parent.depth + GPU_HIERARCHY_DEPTH_STEP,
            category_id: (group / 16) as f32,
            aggregate_bytes: bytes,
            aggregate_is_junk: group % 16 >= 8,
            aggregate_has_large_file_glow: group % 8 >= 4,
            aggregate_is_critical_package: group % 4 >= 2,
            aggregate_is_package: group % 2 == 1,
        });
    }
    append_weighted_tasks(queue, items, nodes, parent_x, parent_y, parent_w, parent_h);
}

fn append_die_child_tasks(
    queue: &mut VecDeque<LayoutTask>,
    children: &[u32],
    nodes: &[FileNode],
    parent: LayoutTask,
    total_weight: u64,
    index: &VolumeIndex,
    detail: DetailBudget,
) {
    let mut detailed_files = 0usize;
    let mut aggregate_bytes = [0u64; 64];
    for &node_idx in children
        .iter()
        .filter(|&&node_idx| nodes[node_idx as usize].size > 0)
    {
        let node = &nodes[node_idx as usize];
        if node.is_dir() {
            continue;
        }
        let fraction = node.size as f64 / total_weight as f64;
        if detailed_files < detail.max_children && fraction >= detail.min_fraction {
            detailed_files += 1;
        } else {
            let node_idx = node_idx as usize;
            let name = index.node_name(node_idx);
            let has_glow = is_large_media_glow(index, node_idx);
            let is_critical = is_critical_package(name, node.size);
            let is_package = is_package_file(name, node.size);
            let group = category_id_for_node(index, node_idx) as usize * 16
                + usize::from(node.flags & NODE_FLAG_JUNK != 0) * 8
                + usize::from(has_glow) * 4
                + usize::from(is_critical) * 2
                + usize::from(is_package);
            aggregate_bytes[group] = aggregate_bytes[group].saturating_add(node.size);
        }
    }

    let mut items = Vec::with_capacity(children.len().min(detail.max_children + 2));
    let mut detailed_files_left = detailed_files;
    for &raw_idx in children
        .iter()
        .filter(|&&node_idx| nodes[node_idx as usize].size > 0)
    {
        let node_idx = raw_idx as usize;
        let node = nodes[node_idx];
        let is_detailed_file = !node.is_dir()
            && detailed_files_left > 0
            && node.size as f64 / total_weight as f64 >= detail.min_fraction;
        if !node.is_dir() && !is_detailed_file {
            continue;
        }
        if is_detailed_file {
            detailed_files_left -= 1;
        }
        let category_id = category_id_for_node(index, node_idx);
        items.push(LayoutTask {
            node_idx,
            x: 0.0,
            y: 0.0,
            w: 0.0,
            h: 0.0,
            depth: 1.0,
            category_id,
            aggregate_bytes: 0,
            aggregate_is_junk: false,
            aggregate_has_large_file_glow: false,
            aggregate_is_critical_package: false,
            aggregate_is_package: false,
        });
    }
    for (group, &bytes) in aggregate_bytes.iter().enumerate() {
        if bytes == 0 {
            continue;
        }
        items.push(LayoutTask {
            node_idx: parent.node_idx,
            x: 0.0,
            y: 0.0,
            w: 0.0,
            h: 0.0,
            depth: 1.0,
            category_id: (group / 16) as f32,
            aggregate_bytes: bytes,
            aggregate_is_junk: group % 16 >= 8,
            aggregate_has_large_file_glow: group % 8 >= 4,
            aggregate_is_critical_package: group % 4 >= 2,
            aggregate_is_package: group % 2 == 1,
        });
    }
    if items.is_empty() {
        return;
    }

    append_weighted_tasks(
        queue,
        items,
        nodes,
        DIE_CONTENT_LEFT,
        DIE_CONTENT_TOP,
        DIE_CONTENT_WIDTH,
        DIE_CONTENT_HEIGHT,
    );
}

fn append_weighted_tasks(
    queue: &mut VecDeque<LayoutTask>,
    mut items: Vec<LayoutTask>,
    nodes: &[FileNode],
    x: f32,
    y: f32,
    w: f32,
    h: f32,
) {
    if items.is_empty() {
        return;
    }

    items.sort_unstable_by(|left, right| {
        let left_weight = if left.aggregate_bytes > 0 {
            left.aggregate_bytes
        } else {
            nodes[left.node_idx].size
        };
        let right_weight = if right.aggregate_bytes > 0 {
            right.aggregate_bytes
        } else {
            nodes[right.node_idx].size
        };
        right_weight
            .cmp(&left_weight)
            .then_with(|| left.node_idx.cmp(&right.node_idx))
            .then_with(|| left.aggregate_is_junk.cmp(&right.aggregate_is_junk))
    });

    let mut prefix_weights = Vec::with_capacity(items.len() + 1);
    prefix_weights.push(0u128);
    for item in &items {
        let weight = if item.aggregate_bytes > 0 {
            item.aggregate_bytes
        } else {
            nodes[item.node_idx].size
        };
        prefix_weights.push(prefix_weights.last().copied().unwrap_or_default() + weight as u128);
    }

    let mut regions = VecDeque::from([DieRegion {
        start: 0,
        end: items.len(),
        x,
        y,
        w,
        h,
    }]);
    while let Some(region) = regions.pop_front() {
        if region.end - region.start == 1 {
            let mut item = items[region.start];
            item.x = region.x;
            item.y = region.y;
            item.w = region.w;
            item.h = region.h;
            queue.push_back(item);
            continue;
        }

        let total = prefix_weights[region.end] - prefix_weights[region.start];
        let halfway = prefix_weights[region.start] + total / 2;
        let mut split = region.start + 1;
        let mut closest_distance = u128::MAX;
        for candidate in (region.start + 1)..region.end {
            let left_weight = prefix_weights[candidate] - prefix_weights[region.start];
            let distance = left_weight.abs_diff(halfway);
            if distance < closest_distance {
                closest_distance = distance;
                split = candidate;
            }
        }
        let fraction =
            ((prefix_weights[split] - prefix_weights[region.start]) as f64 / total as f64) as f32;
        let fraction = fraction.clamp(0.0001, 0.9999);
        if region.w >= region.h {
            let split_width = region.w * fraction;
            regions.push_back(DieRegion {
                start: region.start,
                end: split,
                x: region.x,
                y: region.y,
                w: split_width,
                h: region.h,
            });
            regions.push_back(DieRegion {
                start: split,
                end: region.end,
                x: region.x + split_width,
                y: region.y,
                w: region.w - split_width,
                h: region.h,
            });
        } else {
            let split_height = region.h * fraction;
            regions.push_back(DieRegion {
                start: region.start,
                end: split,
                x: region.x,
                y: region.y,
                w: region.w,
                h: split_height,
            });
            regions.push_back(DieRegion {
                start: split,
                end: region.end,
                x: region.x,
                y: region.y + split_height,
                w: region.w,
                h: region.h - split_height,
            });
        }
    }
}

#[derive(Clone, Copy)]
struct DieRegion {
    start: usize,
    end: usize,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
}

#[must_use]
pub fn category_id_for_root_name(name: &str) -> f32 {
    let root_name = name.rsplit('\\').next().unwrap_or(name);
    if root_name.eq_ignore_ascii_case("Windows")
        || root_name.eq_ignore_ascii_case("System Volume Information")
        || root_name.eq_ignore_ascii_case("$Recycle.Bin")
        || root_name.eq_ignore_ascii_case("pagefile.sys")
        || root_name.eq_ignore_ascii_case("hiberfil.sys")
        || root_name.eq_ignore_ascii_case("swapfile.sys")
        || root_name.eq_ignore_ascii_case("DumpStack.log.tmp")
        || root_name.eq_ignore_ascii_case("$MFT")
        || root_name.eq_ignore_ascii_case("$LogFile")
        || root_name.eq_ignore_ascii_case("$Bitmap")
    {
        0.0
    } else if root_name.eq_ignore_ascii_case("Program Files")
        || root_name.eq_ignore_ascii_case("Program Files (x86)")
        || root_name.eq_ignore_ascii_case("ProgramData")
    {
        1.0
    } else if root_name.eq_ignore_ascii_case("Games")
        || root_name.eq_ignore_ascii_case("Media")
        || root_name.eq_ignore_ascii_case("Videos")
        || root_name.eq_ignore_ascii_case("Music")
    {
        3.0
    } else {
        2.0
    }
}

/// Matches the user-protected Windows locations without changing their base category.
pub fn is_win32_protected_path(path: &str) -> bool {
    let normalized = path
        .trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .to_ascii_lowercase();
    let root_protected = [
        r"c:\system volume information",
        r"c:\recovery",
        r"c:\documents and settings",
        r"c:\windows\system32",
        r"c:\windows\syswow64",
        r"c:\windows\winsxs",
        r"c:\windows\boot",
        r"c:\windows\systemapps",
        r"c:\windows\serviceprofiles",
        r"c:\windows\security",
        r"c:\windows\fonts",
        r"c:\windows\microsoft.net",
        r"c:\windows\assembly",
    ];
    if root_protected
        .iter()
        .any(|root| normalized == *root || normalized.starts_with(&format!("{root}\\")))
    {
        return true;
    }
    let Some(name) = normalized.strip_prefix(r"c:\") else {
        return false;
    };
    !name.contains('\\') && (name.ends_with(".sys") || name.ends_with(".inf"))
}

pub fn is_win32_protected_folder_path(path: &str) -> bool {
    let normalized = path
        .trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    [
        r"c:\system volume information",
        r"c:\recovery",
        r"c:\documents and settings",
        r"c:\windows\system32",
        r"c:\windows\winsxs",
        r"c:\windows\boot",
        r"c:\windows\systemapps",
        r"c:\windows\security",
        r"c:\windows\fonts",
        r"c:\windows\assembly",
    ]
    .iter()
    .any(|folder| normalized == *folder)
}

fn is_win32_lock_target_node(index: &VolumeIndex, node_idx: usize) -> bool {
    if !index.volume_root.trim_end_matches('\\').eq_ignore_ascii_case("C:") {
        return false;
    }
    let Some(node) = index.nodes.get(node_idx) else {
        return false;
    };
    let name = index.node_name(node_idx);
    let parent_idx = node.parent_frn as usize;
    if parent_idx == NTFS_ROOT_FRN as usize {
        return (!node.is_dir()
            && name.len() >= 4
            && name[name.len() - 4..].eq_ignore_ascii_case(".sys"))
            || (node.is_dir()
                && ["system volume information", "recovery", "documents and settings"]
                    .iter()
                    .any(|target| name.eq_ignore_ascii_case(target)));
    }
    if !node.is_dir() || !index.node_name(parent_idx).eq_ignore_ascii_case("Windows") {
        return false;
    }
    index.nodes.get(parent_idx).is_some_and(|parent| parent.parent_frn == NTFS_ROOT_FRN)
        && ["system32", "winsxs", "boot", "systemapps", "security", "fonts", "assembly"]
            .iter()
            .any(|target| name.eq_ignore_ascii_case(target))
}

fn is_win32_protected_node(index: &VolumeIndex, node_idx: usize) -> bool {
    if !index
        .volume_root
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .eq_ignore_ascii_case("C:")
    {
        return false;
    }
    const ROOT_DIRS: &[&str] = &[
        "system volume information",
        "recovery",
        "documents and settings",
    ];
    const WINDOWS_DIRS: &[&str] = &[
        "system32",
        "syswow64",
        "winsxs",
        "boot",
        "systemapps",
        "serviceprofiles",
        "security",
        "fonts",
        "microsoft.net",
        "assembly",
    ];
    let mut cursor = node_idx;
    while let Some(node) = index.nodes.get(cursor) {
        let name = index.node_name(cursor);
        let parent_idx = node.parent_frn as usize;
        if parent_idx == NTFS_ROOT_FRN as usize
            && (ROOT_DIRS
                .iter()
                .any(|protected| name.eq_ignore_ascii_case(protected))
                || (!node.is_dir()
                    && (name.len() >= 4
                        && (name[name.len() - 4..].eq_ignore_ascii_case(".sys")
                            || name[name.len() - 4..].eq_ignore_ascii_case(".inf")))))
        {
            return true;
        }
        if WINDOWS_DIRS
            .iter()
            .any(|protected| name.eq_ignore_ascii_case(protected))
            && index.node_name(parent_idx).eq_ignore_ascii_case("Windows")
            && index
                .nodes
                .get(parent_idx)
                .is_some_and(|parent| parent.parent_frn == NTFS_ROOT_FRN)
        {
            return true;
        }
        if parent_idx == cursor || parent_idx == NTFS_ROOT_FRN as usize {
            break;
        }
        cursor = parent_idx;
    }
    false
}

/// Matches the user-protected Windows locations without changing their base category.
/// Returns only intersecting nodes that are at least 2 px in both screen dimensions.
#[must_use]
pub fn cull_gpu_nodes(layout: &[GpuNode], viewport: GpuViewport) -> Vec<GpuNode> {
    layout
        .iter()
        .copied()
        .filter(|node| is_gpu_node_visible(node, viewport))
        .take(MAX_VISIBLE_GPU_NODES)
        .collect()
}

/// Returns node indices corresponding exactly to the culled GPU node sequence.
pub fn cull_gpu_node_indices(
    layout: &[GpuNode],
    node_indices: &[usize],
    viewport: GpuViewport,
) -> Result<Vec<usize>, String> {
    if layout.len() != node_indices.len() {
        return Err(String::from(
            "GPU layout and node index buffers have different lengths.",
        ));
    }
    Ok(layout
        .iter()
        .zip(node_indices)
        .filter(|(node, _)| is_gpu_node_visible(node, viewport))
        .take(MAX_VISIBLE_GPU_NODES)
        .map(|(_, index)| *index)
        .collect())
}

/// Returns layout positions so parallel metadata remains aligned with visible GPU nodes.
pub fn cull_gpu_node_positions(layout: &[GpuNode], viewport: GpuViewport) -> Vec<usize> {
    layout
        .iter()
        .enumerate()
        .filter(|(_, node)| is_gpu_node_visible(node, viewport))
        .take(MAX_VISIBLE_GPU_NODES)
        .map(|(position, _)| position)
        .collect()
}

/// Returns the visible node indices and their encoded inspection metadata in identical order.
pub fn cull_gpu_node_metadata(
    layout: &[GpuNode],
    node_indices: &[usize],
    aggregate_sizes: &[u64],
    index: &VolumeIndex,
    diff: Option<&crate::snapshot::DiffIndex>,
    viewport: GpuViewport,
) -> Result<(Vec<usize>, Vec<String>), String> {
    if layout.len() != node_indices.len() || layout.len() != aggregate_sizes.len() {
        return Err(String::from(
            "GPU layout and metadata source buffers have different lengths.",
        ));
    }

    let positions = cull_gpu_node_positions(layout, viewport);
    gpu_node_metadata_at_positions(
        layout,
        node_indices,
        aggregate_sizes,
        index,
        diff,
        &positions,
    )
}

/// Resolves visible metadata for precomputed layout positions without changing their order.
pub fn gpu_node_metadata_at_positions(
    layout: &[GpuNode],
    node_indices: &[usize],
    aggregate_sizes: &[u64],
    index: &VolumeIndex,
    diff: Option<&crate::snapshot::DiffIndex>,
    positions: &[usize],
) -> Result<(Vec<usize>, Vec<String>), String> {
    if layout.len() != node_indices.len() || layout.len() != aggregate_sizes.len() {
        return Err(String::from(
            "GPU layout and metadata source buffers have different lengths.",
        ));
    }

    let mut visible_indices = Vec::with_capacity(positions.len());
    let mut visible_labels = Vec::with_capacity(positions.len());
    let mut label_bytes = 0usize;
    for &position in positions {
        let Some(&node_idx) = node_indices.get(position) else {
            return Err(String::from(
                "A visible GPU label has no matching MFT node.",
            ));
        };
        let Some(gpu_node) = layout.get(position) else {
            return Err(String::from(
                "A visible GPU label has no matching GPU node.",
            ));
        };
        let Some(&aggregate_size) = aggregate_sizes.get(position) else {
            return Err(String::from(
                "A visible GPU label has no matching aggregate size.",
            ));
        };
        let node = index
            .nodes
            .get(node_idx)
            .filter(|node| node.is_in_use())
            .ok_or_else(|| {
                String::from("A visible GPU label no longer matches the volume index.")
            })?;
        let size = if aggregate_size > 0 {
            aggregate_size
        } else {
            node.size
        };
        let path = index.build_full_path(node_idx);
        let win32_protected = is_win32_protected_path(&path);
        let win32_protected_folder =
            aggregate_size == 0 && node.is_dir() && is_win32_protected_folder_path(&path);
        let gpu_flags = gpu_node.flags as u16;
        let junk = gpu_flags & 1 != 0;
        let reclaimable = junk && !crate::cleaner::is_safelisted_path(&path) && !win32_protected;
        let name = if aggregate_size > 0 {
            VISIBLE_AGGREGATE_LABEL_NAME
        } else {
            index.node_name(node_idx)
        };
        let is_aggregate = aggregate_size > 0;
        let node_diff =
            diff.and_then(|lookup| lookup.diff_for(u32::try_from(node_idx).unwrap_or(u32::MAX)));
        debug_assert!(node_diff.is_none_or(|entry| diff_kind_name(entry.kind) != "Unchanged"));
        // The path is the only unbounded field, so it absorbs the remaining label budget first.
        let estimated_label_bytes = name.len().saturating_add(path.len()).saturating_add(96);
        let label_path =
            if label_bytes.saturating_add(estimated_label_bytes) > MAX_VISIBLE_LABEL_BYTES {
                shorten_path(&path, LABEL_PATH_TAIL_CHARS)
            } else {
                path
            };
        let label = VisibleNodeLabel {
            name: name.to_string(),
            size_bytes: size,
            path: label_path,
            category_id: gpu_node.category_id as u8,
            junk,
            reclaimable,
            is_directory: !is_aggregate && gpu_flags & 4 != 0,
            is_aggregate,
            parent_node_index: node.parent_frn,
            diff_kind: node_diff.map_or(0, |entry| entry.kind),
            diff_bytes: node_diff.map_or(0, |entry| entry.delta_bytes),
            win32_protected,
            win32_protected_folder,
        }
        .encode();
        label_bytes = label_bytes.saturating_add(label.len());
        visible_indices.push(node_idx);
        visible_labels.push(label);
    }

    debug_assert_eq!(visible_indices.len(), visible_labels.len());
    Ok((visible_indices, visible_labels))
}

fn is_gpu_node_visible(node: &GpuNode, viewport: GpuViewport) -> bool {
    let right = node.x + node.w;
    let bottom = node.y + node.h;
    if right <= viewport.left
        || node.x >= viewport.right
        || bottom <= viewport.top
        || node.y >= viewport.bottom
    {
        return false;
    }
    let width_px = node.w * viewport.viewport_height * viewport.zoom;
    let height_px = node.h * viewport.viewport_height * viewport.zoom;
    width_px >= 2.0 && height_px >= 2.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mft::NODE_FLAG_IN_USE;
    use bytemuck::Zeroable;

    fn test_index() -> VolumeIndex {
        let mut nodes = vec![FileNode::default(); 11];
        nodes[5] = FileNode {
            size: 1000,
            parent_frn: 5,
            flags: NODE_FLAG_IN_USE | NODE_FLAG_DIR,
            ..FileNode::default()
        };
        nodes[6] = FileNode {
            size: 600,
            parent_frn: 5,
            flags: NODE_FLAG_IN_USE | NODE_FLAG_DIR,
            ..FileNode::default()
        };
        nodes[7] = FileNode {
            size: 400,
            parent_frn: 5,
            flags: NODE_FLAG_IN_USE,
            ..FileNode::default()
        };
        nodes[8] = FileNode {
            size: 600,
            parent_frn: 6,
            flags: NODE_FLAG_IN_USE | NODE_FLAG_JUNK,
            ..FileNode::default()
        };
        let mut name_arena = Vec::new();
        for (idx, name) in [(6, "Games"), (7, "report.txt"), (8, "cache.tmp")] {
            nodes[idx].name_offset = name_arena.len() as u32;
            nodes[idx].name_len = name.len() as u16;
            name_arena.extend_from_slice(name.as_bytes());
        }
        VolumeIndex {
            volume_root: String::from("C:\\"),
            volume_serial: 0x1A2B_3C4D,
            nodes,
            name_arena,
            total_files: 2,
            total_dirs: 1,
            total_bytes: 1000,
            elapsed_ms: 0,
            journal_id: 0,
            journal_next_usn: 0,
        }
    }

    fn full_viewport() -> GpuViewport {
        GpuViewport {
            left: 0.0,
            top: 0.0,
            right: 1.0,
            bottom: 1.0,
            zoom: 1.0,
            viewport_width: 100.0,
            viewport_height: 100.0,
        }
    }

    #[test]
    fn layout_is_deterministic_and_carries_category_and_junk_metadata() {
        let index = test_index();
        let first = build_gpu_layout(&index);
        let (indexed_layout, node_indices, _) = build_gpu_layout_indexed(&index);
        assert_eq!(first, build_gpu_layout(&index));
        assert_eq!(indexed_layout, first);
        assert_eq!(node_indices, vec![6, 7, 8]);
        assert_eq!(first.len(), 3);
        assert_eq!(first[0].category_id, 3.0);
        assert_eq!(first[0].flags, GPU_FLAG_DIRECTORY + GPU_FLAG_CONTAINER);
        assert_eq!(first[1].flags, 0.0);
        assert_eq!(first[2].flags, 1.0);
        assert_eq!(first[0].depth, GPU_HIERARCHY_DEPTH_STEP);
        assert_eq!(first[2].depth, 2.0 * GPU_HIERARCHY_DEPTH_STEP);
        assert!(
            first[0].depth < first[2].depth,
            "container instances must precede their nested child instances"
        );
        assert!((first[0].x - DIE_CONTENT_LEFT).abs() < f32::EPSILON);
        assert!((first[0].y - DIE_CONTENT_TOP).abs() < f32::EPSILON);
        assert!(
            (first[0].w * first[0].h / (DIE_CONTENT_WIDTH * DIE_CONTENT_HEIGHT) - 0.6).abs()
                < f32::EPSILON
        );
        assert!(
            (first[1].w * first[1].h / (DIE_CONTENT_WIDTH * DIE_CONTENT_HEIGHT) - 0.4).abs()
                < f32::EPSILON
        );
    }

    #[test]
    fn root_system_and_virtual_memory_entries_are_classified_as_system() {
        for path in [
            r"C:\pagefile.sys",
            r"c:\HIBERFIL.SYS",
            r"C:\swapfile.sys",
            r"C:\DumpStack.log.tmp",
            r"C:\$Recycle.Bin",
            r"C:\System Volume Information",
        ] {
            assert_eq!(category_id_for_root_name(path), 0.0, "{path}");
        }
    }

    #[test]
    fn top_level_functional_blocks_fill_a_centered_cpu_die_without_stripes() {
        let mut index = VolumeIndex {
            volume_root: String::from("C:\\"),
            volume_serial: 0x1A2B_3C4D,
            nodes: vec![FileNode::default(); 10],
            name_arena: Vec::new(),
            total_files: 0,
            total_dirs: 4,
            total_bytes: 1000,
            elapsed_ms: 0,
            journal_id: 0,
            journal_next_usn: 0,
        };
        index.nodes[5] = FileNode {
            size: 1000,
            parent_frn: 5,
            flags: NODE_FLAG_IN_USE | NODE_FLAG_DIR,
            ..FileNode::default()
        };
        for (node_idx, size) in [(6, 400), (7, 300), (8, 200), (9, 100)] {
            index.nodes[node_idx] = FileNode {
                size,
                parent_frn: 5,
                flags: NODE_FLAG_IN_USE | NODE_FLAG_DIR,
                ..FileNode::default()
            };
        }

        let (layout, indices, _) = build_gpu_layout_indexed(&index);
        let mut sorted_indices = indices.clone();
        sorted_indices.sort_unstable();
        assert_eq!(sorted_indices, vec![6, 7, 8, 9]);
        assert!(layout.iter().all(|node| {
            node.x >= DIE_CONTENT_LEFT
                && node.y >= DIE_CONTENT_TOP
                && node.x + node.w <= DIE_CONTENT_LEFT + DIE_CONTENT_WIDTH
                && node.y + node.h <= DIE_CONTENT_TOP + DIE_CONTENT_HEIGHT
        }));
        assert!(layout.iter().any(|node| node.h < DIE_CONTENT_HEIGHT));
        assert!(layout.iter().any(|node| node.w < DIE_CONTENT_WIDTH));
    }

    #[test]
    fn child_rectangles_are_inset_below_the_parent_header() {
        let (layout, indices, _) = build_gpu_layout_indexed(&test_index());
        let parent_idx = indices
            .iter()
            .position(|&idx| idx == 6)
            .expect("directory parent is laid out");
        let child_idx = indices
            .iter()
            .position(|&idx| idx == 8)
            .expect("directory child is laid out");
        let parent = layout[parent_idx];
        let child = layout[child_idx];

        assert!(child.x > parent.x);
        assert!(child.y > parent.y);
        assert!(child.x + child.w < parent.x + parent.w);
        assert!(child.y + child.h < parent.y + parent.h);
    }

    #[test]
    fn viewport_culling_keeps_two_pixel_nodes_and_removes_smaller_or_offscreen_nodes() {
        let nodes = [
            GpuNode {
                x: 0.0,
                y: 0.0,
                w: 0.0199,
                h: 0.0199,
                ..GpuNode::zeroed()
            },
            GpuNode {
                x: 0.1,
                y: 0.1,
                w: 0.02,
                h: 0.02,
                ..GpuNode::zeroed()
            },
            GpuNode {
                x: 0.2,
                y: 0.2,
                w: 0.5,
                h: 0.01,
                ..GpuNode::zeroed()
            },
            GpuNode {
                x: 1.1,
                y: 0.1,
                w: 0.1,
                h: 0.1,
                ..GpuNode::zeroed()
            },
        ];
        let visible = cull_gpu_nodes(&nodes, full_viewport());
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0], nodes[1]);
    }

    #[test]
    fn viewport_culling_uses_aspect_corrected_world_pixel_scale() {
        let nodes = [
            GpuNode {
                x: 0.1,
                y: 0.1,
                w: 0.015,
                h: 0.03,
                ..GpuNode::zeroed()
            },
            GpuNode {
                x: 0.2,
                y: 0.2,
                w: 0.02,
                h: 0.02,
                ..GpuNode::zeroed()
            },
        ];
        let viewport = GpuViewport {
            viewport_width: 400.0,
            viewport_height: 100.0,
            ..full_viewport()
        };

        assert_eq!(cull_gpu_nodes(&nodes, viewport), vec![nodes[1]]);
    }

    #[test]
    fn viewport_culling_caps_transmission_at_twenty_thousand_nodes() {
        let visible_node = GpuNode {
            x: 0.1,
            y: 0.1,
            w: 0.02,
            h: 0.02,
            ..GpuNode::zeroed()
        };
        let layout = vec![visible_node; MAX_VISIBLE_GPU_NODES + 1];

        assert_eq!(
            cull_gpu_nodes(&layout, full_viewport()).len(),
            MAX_VISIBLE_GPU_NODES
        );
    }

    #[test]
    fn active_layout_root_contains_only_the_selected_subtree() {
        let index = test_index();
        let (layout, indices, _) = build_gpu_layout_indexed_from(&index, 6);
        assert_eq!(indices, vec![8]);
        assert_eq!(layout.len(), 1);
        assert_eq!(layout[0].category_id, 3.0);
    }

    #[test]
    fn subpixel_children_are_coalesced_into_a_visible_micro_cell() {
        let mut index = test_index();
        index.nodes.resize(307, FileNode::default());
        index.nodes[6].size = 300;
        for node in index.nodes.iter_mut().take(307).skip(9) {
            *node = FileNode {
                size: 1,
                parent_frn: 6,
                flags: NODE_FLAG_IN_USE,
                ..FileNode::default()
            };
        }
        let (layout, indices, aggregate_sizes) = build_gpu_layout_indexed(&index);
        let aggregate_position = aggregate_sizes
            .iter()
            .position(|&size| size == 298)
            .expect("small children are coalesced");
        assert_eq!(indices[aggregate_position], 6);
        assert_eq!(
            layout[aggregate_position].flags as u32 & GPU_FLAG_MICRO_AGGREGATE as u32,
            GPU_FLAG_MICRO_AGGREGATE as u32
        );
    }

    #[test]
    fn viewport_culling_keeps_node_indices_aligned_with_gpu_instances() {
        let nodes = [
            GpuNode {
                x: 0.1,
                y: 0.1,
                w: 0.02,
                h: 0.02,
                ..GpuNode::zeroed()
            },
            GpuNode {
                x: 1.1,
                y: 1.1,
                w: 0.02,
                h: 0.02,
                ..GpuNode::zeroed()
            },
        ];
        let indices = [42, 84];
        assert_eq!(
            cull_gpu_node_indices(&nodes, &indices, full_viewport())
                .expect("index buffer matches layout"),
            vec![42]
        );
        assert!(cull_gpu_node_indices(&nodes, &indices[..1], full_viewport()).is_err());
    }

    #[test]
    fn visible_gpu_metadata_keeps_indices_and_labels_aligned() {
        let index = test_index();
        let (layout, node_indices, aggregate_sizes) = build_gpu_layout_indexed(&index);
        let (visible_indices, labels) = cull_gpu_node_metadata(
            &layout,
            &node_indices,
            &aggregate_sizes,
            &index,
            None,
            full_viewport(),
        )
        .expect("visible node metadata matches the GPU layout");

        assert_eq!(visible_indices, node_indices);
        assert_eq!(labels.len(), layout.len());
        assert!(labels.iter().all(
            |label| label.split('\0').count() == crate::ipc_contract::VISIBLE_LABEL_FIELD_COUNT
        ));
        assert!(cull_gpu_node_metadata(
            &layout,
            &node_indices,
            &aggregate_sizes[..aggregate_sizes.len() - 1],
            &index,
            None,
            full_viewport(),
        )
        .is_err());
    }

    #[test]
    fn viewport_rejects_non_finite_and_empty_bounds() {
        let mut viewport = full_viewport();
        viewport.zoom = f32::NAN;
        assert!(viewport.validate().is_err());
        viewport = full_viewport();
        viewport.right = viewport.left;
        assert!(viewport.validate().is_err());
    }

    /// Builds a root -> data -> N files index with slightly varying sizes.
    fn synthetic_index(node_count: usize, base_size: u64) -> VolumeIndex {
        let mut nodes = vec![FileNode::default(); node_count + 7];
        nodes[NTFS_ROOT_FRN as usize] = FileNode {
            flags: NODE_FLAG_IN_USE | NODE_FLAG_DIR,
            parent_frn: NTFS_ROOT_FRN,
            ..FileNode::default()
        };
        let mut name_arena = Vec::new();
        nodes[6] = FileNode {
            parent_frn: NTFS_ROOT_FRN,
            flags: NODE_FLAG_IN_USE | NODE_FLAG_DIR,
            name_offset: 0,
            name_len: 4,
            ..FileNode::default()
        };
        name_arena.extend_from_slice(b"Data");
        let mut total_bytes = 0u64;
        for (idx, node) in nodes.iter_mut().enumerate().take(node_count + 7).skip(7) {
            let size = base_size.saturating_add(u64::try_from(idx % 97).unwrap_or(0));
            total_bytes = total_bytes.saturating_add(size);
            *node = FileNode {
                size,
                parent_frn: 6,
                flags: NODE_FLAG_IN_USE,
                name_offset: u32::try_from(name_arena.len()).unwrap_or(0),
                name_len: 8,
                ..FileNode::default()
            };
            name_arena.extend_from_slice(b"file.bin");
        }
        nodes[6].size = total_bytes;
        VolumeIndex {
            volume_root: String::from("C:\\"),
            volume_serial: 0x1A2B_3C4D,
            nodes,
            name_arena,
            total_files: u64::try_from(node_count).unwrap_or(0),
            total_dirs: 2,
            total_bytes,
            elapsed_ms: 0,
            journal_id: 0,
            journal_next_usn: 0,
        }
    }

    #[test]
    fn large_index_layout_stays_within_the_memory_and_node_budget() {
        let index = synthetic_index(160_000, 4096);
        assert!(
            layout_scratch_bytes(index.nodes.len(), index.nodes.len() - 1)
                <= MAX_LAYOUT_SCRATCH_BYTES
        );

        let start = std::time::Instant::now();
        let (layout, indices, aggregates, stats) =
            build_gpu_layout_with_stats(&index, NTFS_ROOT_FRN as usize);
        let elapsed = start.elapsed();

        assert!(!stats.flat);
        assert_eq!(stats.emitted_nodes, layout.len());
        assert!(layout.len() <= MAX_LAYOUT_NODES);
        assert!(stats.scratch_bytes <= MAX_LAYOUT_SCRATCH_BYTES);
        assert_eq!(layout.len(), indices.len());
        assert_eq!(layout.len(), aggregates.len());
        assert!(
            elapsed.as_secs_f64() < 5.0,
            "layout of {} nodes took {elapsed:?}",
            index.nodes.len()
        );
        eprintln!(
            "layout: {} nodes -> {} blocks in {elapsed:?} ({} B scratch)",
            index.nodes.len(),
            layout.len(),
            stats.scratch_bytes
        );
    }

    #[test]
    fn large_volumes_within_scratch_budget_keep_the_hierarchical_die_layout() {
        let index = synthetic_index(MAX_LAYOUT_NODES + 10, 1024);
        let (layout, indices, aggregates, stats) =
            build_gpu_layout_with_stats(&index, NTFS_ROOT_FRN as usize);

        assert!(!stats.flat);
        assert!(layout.len() < MAX_LAYOUT_NODES);
        assert_eq!(indices.first(), Some(&6));
        assert_eq!(
            layout.first().map(|node| node.depth),
            Some(GPU_HIERARCHY_DEPTH_STEP)
        );
        assert_eq!(
            layout
                .first()
                .map(|node| node.flags as u32
                    & (GPU_FLAG_DIRECTORY as u32 | GPU_FLAG_CONTAINER as u32)),
            Some(GPU_FLAG_DIRECTORY as u32 | GPU_FLAG_CONTAINER as u32)
        );
        assert!(
            layout
                .iter()
                .any(|node| node.depth > GPU_HIERARCHY_DEPTH_STEP),
            "large-volume fallback avoidance must retain nested child blocks"
        );
        assert_eq!(layout.len(), indices.len());
        assert_eq!(layout.len(), aggregates.len());
        assert!(
            aggregates.iter().any(|&size| size > 0),
            "the remainder cell keeps the volume total visible"
        );
        assert!(layout.iter().all(|node| {
            node.x >= DIE_CONTENT_LEFT - f32::EPSILON
                && node.y >= DIE_CONTENT_TOP - f32::EPSILON
                && node.x + node.w <= DIE_CONTENT_LEFT + DIE_CONTENT_WIDTH + 0.001
                && node.y + node.h <= DIE_CONTENT_TOP + DIE_CONTENT_HEIGHT + 0.001
        }));
    }

    #[test]
    fn label_paths_are_shortened_from_the_left_without_splitting_characters() {
        let long = r"C:\Users\Example\AppData\Local\Microsoft\Windows\Explorer\thumbcache_256.db";
        let shortened = shorten_path(long, 24);
        assert!(shortened.starts_with("..\\"));
        assert!(long.ends_with(shortened.trim_start_matches("..\\")));
        assert_eq!(shorten_path(r"C:\short", 24), r"C:\short");

        let unicode = "C:\\Ünicode\\Şehir\\dosya.txt";
        let shortened_unicode = shorten_path(unicode, 6);
        assert!(shortened_unicode.starts_with("..\\"));
        assert!(unicode.ends_with(shortened_unicode.trim_start_matches("..\\")));
        assert!(shortened_unicode.chars().count() <= 9);
    }

    #[test]
    fn visible_labels_never_exceed_the_payload_budget() {
        let index = synthetic_index(64, 4096);
        let (layout, node_indices, aggregate_sizes) = build_gpu_layout_indexed(&index);
        let (_, labels) = cull_gpu_node_metadata(
            &layout,
            &node_indices,
            &aggregate_sizes,
            &index,
            None,
            full_viewport(),
        )
        .expect("visible metadata");
        let total: usize = labels.iter().map(String::len).sum();
        assert!(total <= MAX_VISIBLE_LABEL_BYTES);
    }
}
