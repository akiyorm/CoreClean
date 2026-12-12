use std::collections::VecDeque;

use serde::Deserialize;

use crate::ipc_types::GpuNode;
use crate::mft::{
    FileNode, VolumeIndex, NODE_FLAG_DIR, NODE_FLAG_JUNK, NODE_FLAG_REPARSE, NTFS_ROOT_FRN,
};

pub const MAX_VISIBLE_GPU_NODES: usize = 20_000;
const MAX_DETAILED_CHILDREN: usize = 256;
const MIN_DETAILED_CHILD_FRACTION: f64 = 0.005;
const GPU_FLAG_DIRECTORY: f32 = 4.0;
pub const GPU_FLAG_MICRO_AGGREGATE: f32 = 16.0;
const GPU_FLAG_CONTAINER: f32 = 64.0;
const ROOT_LAYOUT_DEPTH: f32 = 0.0;
const GPU_HIERARCHY_DEPTH_STEP: f32 = 1.0;
const DIE_CONTENT_LEFT: f32 = 0.08;
const DIE_CONTENT_TOP: f32 = 0.15;
const DIE_CONTENT_WIDTH: f32 = 0.84;
const DIE_CONTENT_HEIGHT: f32 = 0.70;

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
    let nodes = &index.nodes;
    let len = nodes.len();
    if active_root_id >= len
        || !nodes[active_root_id].is_in_use()
        || !nodes[active_root_id].is_dir()
        || nodes[active_root_id].is_reparse()
    {
        return (Vec::new(), Vec::new(), Vec::new());
    }

    let mut child_counts = vec![0usize; len];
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

    let mut offsets = vec![0usize; len + 1];
    for idx in 0..len {
        offsets[idx + 1] = offsets[idx].saturating_add(child_counts[idx]);
    }
    let mut children = vec![0usize; offsets[len]];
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
            let slot = write_cursor[parent];
            children[slot] = idx;
            write_cursor[parent] += 1;
        }
    }

    let mut sort_queue = VecDeque::from([active_root_id]);
    let mut sorted_parents = vec![false; len];
    while let Some(parent) = sort_queue.pop_front() {
        if parent >= len || sorted_parents[parent] {
            continue;
        }
        sorted_parents[parent] = true;
        let range = offsets[parent]..offsets[parent + 1];
        children[range.clone()].sort_unstable_by(|left, right| {
            nodes[*right]
                .size
                .cmp(&nodes[*left].size)
                .then_with(|| left.cmp(right))
        });
        for &child_idx in &children[range] {
            let child = &nodes[child_idx];
            if child.is_dir() && !child.is_reparse() {
                sort_queue.push_back(child_idx);
            }
        }
    }

    let root_start = offsets[active_root_id];
    let root_end = offsets[active_root_id + 1];
    let root_children = &children[root_start..root_end];
    let root_weight = visible_child_weight(root_children, nodes);
    if root_weight == 0 {
        return (Vec::new(), Vec::new(), Vec::new());
    }

    let mut queue = VecDeque::with_capacity(root_children.len().min(4096));
    let root_category = category_for_node(index, active_root_id);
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
        },
        root_weight,
        index,
    );

    let mut layout =
        Vec::with_capacity(index.total_files.saturating_add(index.total_dirs) as usize);
    let mut node_indices = Vec::with_capacity(layout.capacity());
    let mut aggregate_sizes = Vec::with_capacity(layout.capacity());
    let total_bytes = index.total_bytes.max(1) as f64;
    while let Some(task) = queue.pop_front() {
        let node = nodes[task.node_idx];
        if task.w <= 0.0 || task.h <= 0.0 {
            continue;
        }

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
        }
        let child_weight =
            if task.aggregate_bytes == 0 && node.is_dir() && node.flags & NODE_FLAG_REPARSE == 0 {
                let child_start = offsets[task.node_idx];
                let child_end = offsets[task.node_idx + 1];
                visible_child_weight(&children[child_start..child_end], nodes)
            } else {
                0
            };
        if child_weight > 0 {
            flags += GPU_FLAG_CONTAINER;
        }
        let visible_size = if task.aggregate_bytes > 0 {
            task.aggregate_bytes
        } else {
            node.size
        };
        let gpu_node = GpuNode {
            x: task.x,
            y: task.y,
            w: task.w,
            h: task.h,
            depth: task.depth,
            category_id: task.category_id,
            flags,
            heat: ((visible_size as f64 / total_bytes).sqrt() as f32).clamp(0.0, 1.0),
        };
        node_indices.push(task.node_idx);
        aggregate_sizes.push(task.aggregate_bytes);
        layout.push(gpu_node);

        if child_weight > 0 {
            let child_start = offsets[task.node_idx];
            let child_end = offsets[task.node_idx + 1];
            let node_children = &children[child_start..child_end];
            append_child_tasks(&mut queue, node_children, nodes, task, child_weight, index);
        }
    }
    (layout, node_indices, aggregate_sizes)
}

fn category_for_node(index: &VolumeIndex, node_idx: usize) -> f32 {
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

fn visible_child_weight(children: &[usize], nodes: &[FileNode]) -> u64 {
    children
        .iter()
        .map(|&idx| nodes[idx].size)
        .filter(|&size| size > 0)
        .fold(0u64, u64::saturating_add)
}

fn append_child_tasks(
    queue: &mut VecDeque<LayoutTask>,
    children: &[usize],
    nodes: &[FileNode],
    parent: LayoutTask,
    total_weight: u64,
    index: &VolumeIndex,
) {
    if parent.depth == 0.0 {
        append_die_child_tasks(queue, children, nodes, parent, total_weight, index);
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
    let mut aggregate_bytes = [0u64; 2];
    for &idx in children.iter().filter(|&&idx| nodes[idx].size > 0) {
        let node = &nodes[idx];
        if node.is_dir() {
            detailed_directories += 1;
            continue;
        }
        let fraction = nodes[idx].size as f64 / total_weight as f64;
        if detailed_files < MAX_DETAILED_CHILDREN && fraction >= MIN_DETAILED_CHILD_FRACTION {
            detailed_files += 1;
        } else {
            let group = usize::from(node.flags & NODE_FLAG_JUNK != 0);
            aggregate_bytes[group] = aggregate_bytes[group].saturating_add(node.size);
        }
    }

    let mut items = Vec::with_capacity(detailed_files + detailed_directories + 2);
    let mut detailed_files_left = detailed_files;
    for idx in children.iter().copied().filter(|&idx| nodes[idx].size > 0) {
        let node = nodes[idx];
        let is_detailed_file = !node.is_dir()
            && detailed_files_left > 0
            && node.size as f64 / total_weight as f64 >= MIN_DETAILED_CHILD_FRACTION;
        if !node.is_dir() && !is_detailed_file {
            continue;
        }
        if is_detailed_file {
            detailed_files_left -= 1;
        }
        let category_id = if parent.node_idx == NTFS_ROOT_FRN as usize {
            category_id_for_root_name(index.node_name(idx))
        } else {
            parent.category_id
        };
        items.push(LayoutTask {
            node_idx: idx,
            x: 0.0,
            y: 0.0,
            w: 0.0,
            h: 0.0,
            depth: parent.depth + GPU_HIERARCHY_DEPTH_STEP,
            category_id,
            aggregate_bytes: 0,
            aggregate_is_junk: false,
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
            category_id: parent.category_id,
            aggregate_bytes: bytes,
            aggregate_is_junk: group == 1,
        });
    }
    append_weighted_tasks(queue, items, nodes, parent_x, parent_y, parent_w, parent_h);
}

fn append_die_child_tasks(
    queue: &mut VecDeque<LayoutTask>,
    children: &[usize],
    nodes: &[FileNode],
    parent: LayoutTask,
    total_weight: u64,
    index: &VolumeIndex,
) {
    let mut detailed_files = 0usize;
    let mut aggregate_bytes = [0u64; 2];
    for &node_idx in children
        .iter()
        .filter(|&&node_idx| nodes[node_idx].size > 0)
    {
        let node = &nodes[node_idx];
        if node.is_dir() {
            continue;
        }
        let fraction = node.size as f64 / total_weight as f64;
        if detailed_files < MAX_DETAILED_CHILDREN && fraction >= MIN_DETAILED_CHILD_FRACTION {
            detailed_files += 1;
        } else {
            let group = usize::from(node.flags & NODE_FLAG_JUNK != 0);
            aggregate_bytes[group] = aggregate_bytes[group].saturating_add(node.size);
        }
    }

    let mut items = Vec::with_capacity(children.len().min(MAX_DETAILED_CHILDREN + 2));
    let mut detailed_files_left = detailed_files;
    for &node_idx in children
        .iter()
        .filter(|&&node_idx| nodes[node_idx].size > 0)
    {
        let node = nodes[node_idx];
        let is_detailed_file = !node.is_dir()
            && detailed_files_left > 0
            && node.size as f64 / total_weight as f64 >= MIN_DETAILED_CHILD_FRACTION;
        if !node.is_dir() && !is_detailed_file {
            continue;
        }
        if is_detailed_file {
            detailed_files_left -= 1;
        }
        let category_id = if parent.node_idx == NTFS_ROOT_FRN as usize {
            category_id_for_root_name(index.node_name(node_idx))
        } else {
            parent.category_id
        };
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
            category_id: parent.category_id,
            aggregate_bytes: bytes,
            aggregate_is_junk: group == 1,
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
    viewport: GpuViewport,
) -> Result<(Vec<usize>, Vec<String>), String> {
    if layout.len() != node_indices.len() || layout.len() != aggregate_sizes.len() {
        return Err(String::from(
            "GPU layout and metadata source buffers have different lengths.",
        ));
    }

    let positions = cull_gpu_node_positions(layout, viewport);
    gpu_node_metadata_at_positions(layout, node_indices, aggregate_sizes, index, &positions)
}

/// Resolves visible metadata for precomputed layout positions without changing their order.
pub fn gpu_node_metadata_at_positions(
    layout: &[GpuNode],
    node_indices: &[usize],
    aggregate_sizes: &[u64],
    index: &VolumeIndex,
    positions: &[usize],
) -> Result<(Vec<usize>, Vec<String>), String> {
    if layout.len() != node_indices.len() || layout.len() != aggregate_sizes.len() {
        return Err(String::from(
            "GPU layout and metadata source buffers have different lengths.",
        ));
    }

    let mut visible_indices = Vec::with_capacity(positions.len());
    let mut visible_labels = Vec::with_capacity(positions.len());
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
        let gpu_flags = gpu_node.flags as u16;
        let junk = gpu_flags & 1 != 0;
        let reclaimable = junk && !crate::cleaner::is_safelisted_path(&path);
        let name = if aggregate_size > 0 {
            "Micro-cell cache"
        } else {
            index.node_name(node_idx)
        };
        let is_aggregate = aggregate_size > 0;
        visible_indices.push(node_idx);
        visible_labels.push(format!(
            "{name}\0{size}\0{path}\0{}\0{}\0{}\0{}\0{}\0{}",
            gpu_node.category_id as u8,
            u8::from(junk),
            u8::from(reclaimable),
            u8::from(!is_aggregate && gpu_flags & 4 != 0),
            u8::from(is_aggregate),
            node.parent_frn
        ));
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
            nodes,
            name_arena,
            total_files: 2,
            total_dirs: 1,
            total_bytes: 1000,
            elapsed_ms: 0,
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
            nodes: vec![FileNode::default(); 10],
            name_arena: Vec::new(),
            total_files: 0,
            total_dirs: 4,
            total_bytes: 1000,
            elapsed_ms: 0,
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
        for node_idx in 9..307 {
            index.nodes[node_idx] = FileNode {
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
            full_viewport(),
        )
        .expect("visible node metadata matches the GPU layout");

        assert_eq!(visible_indices, node_indices);
        assert_eq!(labels.len(), layout.len());
        assert!(labels.iter().all(|label| label.split('\0').count() == 9));
        assert!(cull_gpu_node_metadata(
            &layout,
            &node_indices,
            &aggregate_sizes[..aggregate_sizes.len() - 1],
            &index,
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
}
