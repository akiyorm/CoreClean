use bytemuck::{Pod, Zeroable};

/// Locked application identity and version constants.
pub const APP_NAME: &str = "CoreClean";
pub const APP_VERSION: &str = "1.0.0";
pub const APP_TITLE: &str = "CoreClean v1.0.0";

/// Binary IPC node layout shared between the Rust backend and the WebGL2 instanced renderer.
///
/// Every instance occupies exactly 32 bytes (8 x `f32`, C-compatible layout).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Pod, Zeroable)]
pub struct GpuNode {
    /// Normalized world X coordinate (`0.0..=1.0`).
    pub x: f32,
    /// Normalized world Y coordinate (`0.0..=1.0`).
    pub y: f32,
    /// Normalized bounding box width.
    pub w: f32,
    /// Normalized bounding box height.
    pub h: f32,
    /// Directory hierarchy depth for Semantic Zoom LOD.
    pub depth: f32,
    /// Category index (`0`: System, `1`: Applications, `2`: User Data, `3`: Media/Games).
    pub category_id: f32,
    /// Bitmask (`1.0`: JUNK, `2.0`: LOCKED, `4.0`: DIRECTORY).
    pub flags: f32,
    /// Byte density / thermal glow intensity (`0.0..=1.0`).
    pub heat: f32,
}

const _: () = assert!(std::mem::size_of::<GpuNode>() == 32);
const _: () = assert!(std::mem::align_of::<GpuNode>() == 4);

/// Casts a contiguous slice of `GpuNode` structs into raw bytes without heap copies.
#[must_use]
pub fn gpu_nodes_as_bytes(nodes: &[GpuNode]) -> &[u8] {
    bytemuck::cast_slice(nodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpu_node_size_and_alignment_are_locked() {
        assert_eq!(std::mem::size_of::<GpuNode>(), 32);
        assert_eq!(std::mem::align_of::<GpuNode>(), 4);
    }

    #[test]
    fn gpu_node_casts_cleanly_to_bytes() {
        let node = GpuNode {
            x: 0.25,
            y: 0.5,
            w: 0.125,
            h: 0.0625,
            depth: 2.0,
            category_id: 1.0,
            flags: 5.0,
            heat: 0.75,
        };
        let bytes = gpu_nodes_as_bytes(std::slice::from_ref(&node));
        assert_eq!(bytes.len(), 32);
        let roundtrip: &[GpuNode] = bytemuck::cast_slice(bytes);
        assert_eq!(roundtrip[0], node);
    }
}
