//! Rust <-> TypeScript binary IPC contract for the WebGL2 instance stream.
//!
//! This module is the single executable definition of the layout that crosses the
//! Tauri IPC boundary: the 32-byte `GpuNode` stride, the visible-node metadata
//! payload, the NUL-separated per-instance label encoding, and the layout revision
//! handshake. The regression tests at the bottom pin every one of those details on
//! both sides of the boundary, including the constant declarations inside
//! `src/types/ipc.ts`, so a renderer or engine change cannot silently desynchronize
//! the two ends.

use crate::gpu_layout::MAX_VISIBLE_GPU_NODES;

/// Bytes occupied by one `GpuNode` instance (8 x `f32`).
pub const GPU_NODE_STRIDE_BYTES: usize = 32;

/// Number of `f32` fields per `GpuNode` instance.
pub const GPU_NODE_FIELD_COUNT: usize = 8;

/// Maximum number of instances the backend transmits per viewport refresh.
pub const GPU_NODE_MAX_VISIBLE: usize = MAX_VISIBLE_GPU_NODES;

/// `flags` bit `1`: rule engine marked this node as reclaimable junk.
pub const GPU_FLAG_JUNK: f32 = 1.0;

/// `flags` bit `2`: node is locked or process-guarded.
pub const GPU_FLAG_LOCKED: f32 = 2.0;

/// `flags` bit `4`: node is a directory.
pub const GPU_FLAG_DIRECTORY: f32 = 4.0;

/// `flags` bit `16`: node is a coalesced micro-cell aggregate.
pub const GPU_FLAG_MICRO_AGGREGATE: f32 = 16.0;

/// Separator between the fields of one visible-node label.
pub const VISIBLE_LABEL_SEPARATOR: char = '\0';

/// Number of `NUL`-separated fields in one visible-node label.
pub const VISIBLE_LABEL_FIELD_COUNT: usize = 13;

/// Display name used for coalesced micro-cell aggregates.
pub const VISIBLE_AGGREGATE_LABEL_NAME: &str = "Micro-cell cache";

/// Serialized key of the layout revision in the metadata payload.
pub const METADATA_LAYOUT_REVISION_KEY: &str = "layoutRevision";

/// Serialized key of the visible node index array in the metadata payload.
pub const METADATA_INDICES_KEY: &str = "indices";

/// Serialized key of the visible node label array in the metadata payload.
pub const METADATA_LABELS_KEY: &str = "labels";

/// Visible-node metadata payload returned by the `get_visible_gpu_node_metadata` command.
#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VisibleGpuNodeMetadata {
    pub layout_revision: u64,
    pub indices: Vec<usize>,
    pub labels: Vec<String>,
}

/// Monotonic layout revision guarding the Rust <-> TypeScript instance stream handshake.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct LayoutRevision(u64);

impl LayoutRevision {
    /// Revision of the empty layout before any volume has been indexed.
    pub const INITIAL: Self = Self(0);

    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }

    /// Returns the revision published for the next layout.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.wrapping_add(1))
    }

    /// Returns `true` when the layout still matches the revision a request observed.
    #[must_use]
    pub const fn is_current(self, expected: Self) -> bool {
        self.0 == expected.0
    }
}

/// Decoded per-instance label produced by [`VisibleNodeLabel::encode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VisibleNodeLabel {
    pub name: String,
    pub size_bytes: u64,
    pub path: String,
    pub category_id: u8,
    pub junk: bool,
    pub reclaimable: bool,
    pub is_directory: bool,
    pub is_aggregate: bool,
    pub parent_node_index: u32,
    /// Snapshot diff kind (`0` unchanged, `1` added, `2` removed, `3` grown, `4` shrunk).
    pub diff_kind: u8,
    /// Signed byte delta recorded by the snapshot comparison.
    pub diff_bytes: i64,
    pub win32_protected: bool,
    pub win32_protected_folder: bool,
}

impl VisibleNodeLabel {
    /// Encodes the label into the fixed 9-field NUL-separated wire format.
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "{name}{sep}{size}{sep}{path}{sep}{category}{sep}{junk}{sep}{reclaimable}{sep}{directory}{sep}{aggregate}{sep}{parent}{sep}{diff_kind}{sep}{diff_bytes}{sep}{win32_protected}{sep}{win32_protected_folder}",
            name = self.name,
            sep = VISIBLE_LABEL_SEPARATOR,
            size = self.size_bytes,
            path = self.path,
            category = self.category_id,
            junk = u8::from(self.junk),
            reclaimable = u8::from(self.reclaimable),
            directory = u8::from(self.is_directory),
            aggregate = u8::from(self.is_aggregate),
            parent = self.parent_node_index,
            diff_kind = self.diff_kind,
            diff_bytes = self.diff_bytes,
            win32_protected = u8::from(self.win32_protected),
            win32_protected_folder = u8::from(self.win32_protected_folder),
        )
    }

    /// Decodes and validates one label from the wire format.
    pub fn decode(raw: &str) -> Result<Self, String> {
        let fields: Vec<&str> = raw.split(VISIBLE_LABEL_SEPARATOR).collect();
        if fields.len() != VISIBLE_LABEL_FIELD_COUNT {
            return Err(format!(
                "Invalid visible GPU metadata: expected {VISIBLE_LABEL_FIELD_COUNT} fields, received {}.",
                fields.len()
            ));
        }
        if fields[0].is_empty() {
            return Err(String::from(
                "Invalid visible GPU metadata: the node name is empty.",
            ));
        }
        if fields[2].is_empty() {
            return Err(String::from(
                "Invalid visible GPU metadata: the node path is empty.",
            ));
        }
        let flag_at = |index: usize, name: &str| -> Result<bool, String> {
            match fields[index] {
                "0" => Ok(false),
                "1" => Ok(true),
                value => Err(format!(
                    "Invalid visible GPU metadata: the '{name}' flag must be 0 or 1, received '{value}'."
                )),
            }
        };
        let junk = flag_at(4, "junk")?;
        let reclaimable = flag_at(5, "reclaimable")?;
        let is_directory = flag_at(6, "directory")?;
        let is_aggregate = flag_at(7, "aggregate")?;
        let win32_protected = flag_at(11, "Win32 protected")?;
        let win32_protected_folder = flag_at(12, "Win32 protected folder")?;
        let size_bytes: u64 = fields[1].parse().map_err(|_| {
            format!(
                "Invalid visible GPU metadata: size '{}' is not a non-negative integer.",
                fields[1]
            )
        })?;
        let category_id: u8 = fields[3].parse().map_err(|_| {
            format!(
                "Invalid visible GPU metadata: category id '{}' is not an integer.",
                fields[3]
            )
        })?;
        if category_id > 3 {
            return Err(format!(
                "Invalid visible GPU metadata: category id {category_id} is outside 0..=3."
            ));
        }
        let parent_node_index: u32 = fields[8].parse().map_err(|_| {
            format!(
                "Invalid visible GPU metadata: parent MFT index '{}' is not a valid record index.",
                fields[8]
            )
        })?;
        let diff_kind: u8 = fields[9].parse().map_err(|_| {
            format!(
                "Invalid visible GPU metadata: diff kind '{}' is not an integer.",
                fields[9]
            )
        })?;
        if diff_kind > 4 {
            return Err(format!(
                "Invalid visible GPU metadata: diff kind {diff_kind} is outside 0..=4."
            ));
        }
        let diff_bytes: i64 = fields[10].parse().map_err(|_| {
            format!(
                "Invalid visible GPU metadata: diff bytes '{}' is not an integer.",
                fields[10]
            )
        })?;
        Ok(Self {
            name: fields[0].to_string(),
            size_bytes,
            path: fields[2].to_string(),
            category_id,
            junk,
            reclaimable,
            is_directory,
            is_aggregate,
            parent_node_index,
            diff_kind,
            diff_bytes,
            win32_protected,
            win32_protected_folder,
        })
    }
}

/// Rejects metadata payloads whose index and label arrays are not aligned with the instance buffer.
pub fn validate_visible_metadata(
    node_count: usize,
    indices: &[usize],
    labels: &[String],
) -> Result<(), String> {
    if indices.len() != labels.len() {
        return Err(format!(
            "Visible GPU metadata is misaligned: {} indices and {} labels.",
            indices.len(),
            labels.len()
        ));
    }
    if indices.len() != node_count {
        return Err(format!(
            "Visible GPU metadata is misaligned: {} metadata entries for {node_count} GPU instances.",
            indices.len()
        ));
    }
    if node_count > GPU_NODE_MAX_VISIBLE {
        return Err(format!(
            "Visible GPU metadata exceeds the {GPU_NODE_MAX_VISIBLE} instance transmission limit."
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc_types::GpuNode;
    use bytemuck::Zeroable;

    /// TypeScript constants that must stay byte-identical with the Rust contract.
    const TYPESCRIPT_IPC_SOURCE: &str = include_str!("../../src/types/ipc.ts");

    fn sample_label() -> VisibleNodeLabel {
        VisibleNodeLabel {
            name: String::from("cache_0001.tmp"),
            size_bytes: 4096,
            path: String::from(r"C:\Users\Emre\AppData\Local\Temp\cache_0001.tmp"),
            category_id: 2,
            junk: true,
            reclaimable: true,
            is_directory: false,
            is_aggregate: false,
            parent_node_index: 8_192,
            diff_kind: 3,
            diff_bytes: 4_096,
            win32_protected: false,
            win32_protected_folder: false,
        }
    }

    #[test]
    fn gpu_node_stride_is_locked_at_thirty_two_bytes() {
        assert_eq!(std::mem::size_of::<GpuNode>(), GPU_NODE_STRIDE_BYTES);
        assert_eq!(std::mem::align_of::<GpuNode>(), 4);
        assert_eq!(std::mem::size_of::<GpuNode>(), GPU_NODE_FIELD_COUNT * 4);

        let offsets = [
            std::mem::offset_of!(GpuNode, x),
            std::mem::offset_of!(GpuNode, y),
            std::mem::offset_of!(GpuNode, w),
            std::mem::offset_of!(GpuNode, h),
            std::mem::offset_of!(GpuNode, depth),
            std::mem::offset_of!(GpuNode, category_id),
            std::mem::offset_of!(GpuNode, flags),
            std::mem::offset_of!(GpuNode, heat),
        ];
        assert_eq!(offsets, [0, 4, 8, 12, 16, 20, 24, 28]);
    }

    #[test]
    fn instance_buffers_always_land_on_stride_multiples() {
        for (count, expected_bytes) in [(0usize, 0usize), (1, 32), (7, 224), (4_096, 131_072)] {
            let nodes = vec![GpuNode::zeroed(); count];
            let bytes = crate::ipc_types::gpu_nodes_as_bytes(&nodes);
            assert_eq!(bytes.len(), expected_bytes);
            assert_eq!(bytes.len(), count * GPU_NODE_STRIDE_BYTES);
        }
    }

    #[test]
    fn gpu_flags_are_powers_of_two_and_match_the_renderer_masks() {
        for flag in [
            GPU_FLAG_JUNK,
            GPU_FLAG_LOCKED,
            GPU_FLAG_DIRECTORY,
            GPU_FLAG_MICRO_AGGREGATE,
        ] {
            assert!(flag > 0.0);
            assert_eq!(flag.fract(), 0.0);
            assert_eq!((flag as u32).count_ones(), 1);
        }
        assert_eq!(GPU_FLAG_JUNK as u32, 1);
        assert_eq!(GPU_FLAG_LOCKED as u32, 2);
        assert_eq!(GPU_FLAG_DIRECTORY as u32, 4);
        assert_eq!(GPU_FLAG_MICRO_AGGREGATE as u32, 16);
    }

    #[test]
    fn visible_label_encodes_the_exact_nine_field_wire_format() {
        let encoded = sample_label().encode();
        assert_eq!(
            encoded,
            concat!(
                "cache_0001.tmp\0",
                "4096\0",
                r"C:\Users\Emre\AppData\Local\Temp\cache_0001.tmp",
                "\0",
                "2\0",
                "1\0",
                "1\0",
                "0\0",
                "0\0",
                "8192\0",
                "3\0",
                "4096\0",
                "0\0",
                "0"
            )
        );
        assert_eq!(
            encoded.split(VISIBLE_LABEL_SEPARATOR).count(),
            VISIBLE_LABEL_FIELD_COUNT
        );
    }

    #[test]
    fn visible_label_round_trips_through_decode() {
        let label = sample_label();
        assert_eq!(
            VisibleNodeLabel::decode(&label.encode()).expect("decode encoded label"),
            label
        );

        let aggregate = VisibleNodeLabel {
            name: String::from(VISIBLE_AGGREGATE_LABEL_NAME),
            size_bytes: 12,
            path: String::from(r"C:\Windows\Temp"),
            category_id: 0,
            junk: false,
            reclaimable: false,
            is_directory: false,
            is_aggregate: true,
            parent_node_index: 5,
            diff_kind: 0,
            diff_bytes: 0,
            win32_protected: false,
            win32_protected_folder: false,
        };
        assert_eq!(
            VisibleNodeLabel::decode(&aggregate.encode()).expect("decode aggregate label"),
            aggregate
        );
    }

    #[test]
    fn visible_label_decode_rejects_every_malformed_payload() {
        let valid = sample_label().encode();
        let fields: Vec<&str> = valid.split(VISIBLE_LABEL_SEPARATOR).collect();
        let with_field = |index: usize, value: &str| -> String {
            let mut parts: Vec<String> = fields.iter().map(|field| (*field).to_string()).collect();
            parts[index] = value.to_string();
            parts.join("\0")
        };
        let cases = [
            (fields[..VISIBLE_LABEL_FIELD_COUNT - 1].join("\0"), "field"),
            (format!("{valid}{VISIBLE_LABEL_SEPARATOR}extra"), "field"),
            (with_field(0, ""), "name"),
            (with_field(2, ""), "path"),
            (with_field(1, "-1"), "size"),
            (with_field(1, "abc"), "size"),
            (with_field(3, "7"), "category"),
            (with_field(4, "3"), "flag"),
            (with_field(8, "not_a_record"), "parent"),
            (with_field(9, "9"), "diff kind"),
            (with_field(9, "grow"), "diff kind"),
            (with_field(10, "huge"), "diff bytes"),
        ];
        let negative_delta = with_field(10, "-4096");
        assert_eq!(
            VisibleNodeLabel::decode(&negative_delta)
                .expect("negative deltas are valid")
                .diff_bytes,
            -4_096
        );
        for (payload, expected_fragment) in cases {
            let error = VisibleNodeLabel::decode(&payload)
                .expect_err(&format!("payload must be rejected: {payload:?}"));
            assert!(
                error.to_lowercase().contains(expected_fragment),
                "error '{error}' must mention '{expected_fragment}'"
            );
        }
    }

    #[test]
    fn metadata_payload_alignment_is_enforced() {
        let labels = vec![sample_label().encode()];
        let indices = vec![42usize];
        assert!(validate_visible_metadata(1, &indices, &labels).is_ok());
        assert!(validate_visible_metadata(0, &[], &[]).is_ok());

        let error = validate_visible_metadata(2, &indices, &labels)
            .expect_err("instance count mismatch must be rejected");
        assert!(error.contains("2 GPU instances"));

        let error = validate_visible_metadata(1, &indices, &[])
            .expect_err("label count mismatch must be rejected");
        assert!(error.contains("misaligned"));
    }

    #[test]
    fn metadata_payload_rejects_more_than_the_transmission_limit() {
        let labels = vec![String::new(); GPU_NODE_MAX_VISIBLE + 1];
        let indices = vec![0usize; GPU_NODE_MAX_VISIBLE + 1];
        let error = validate_visible_metadata(GPU_NODE_MAX_VISIBLE + 1, &indices, &labels)
            .expect_err("oversized payload must be rejected");
        assert!(error.contains("transmission limit"));
    }

    #[test]
    fn layout_revision_advances_monotonically_and_detects_stale_layouts() {
        let first = LayoutRevision::INITIAL.next();
        let second = first.next();
        assert_eq!(LayoutRevision::INITIAL.value(), 0);
        assert_eq!(first.value(), 1);
        assert_eq!(second.value(), 2);
        assert!(second > first);
        assert!(first.is_current(LayoutRevision::from_raw(1)));
        assert!(!first.is_current(second));
        assert_eq!(
            LayoutRevision::from_raw(u64::MAX).next(),
            LayoutRevision::INITIAL
        );
    }

    #[test]
    fn metadata_payload_serializes_with_camel_case_keys() {
        let payload = VisibleGpuNodeMetadata {
            layout_revision: 7,
            indices: vec![5, 6],
            labels: vec![sample_label().encode(), sample_label().encode()],
        };
        let serialized = serde_json::to_value(&payload).expect("serialize metadata payload");
        let object = serialized
            .as_object()
            .expect("metadata payload is an object");
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut expected = vec![
            METADATA_LAYOUT_REVISION_KEY,
            METADATA_INDICES_KEY,
            METADATA_LABELS_KEY,
        ];
        expected.sort_unstable();
        assert_eq!(
            keys, expected,
            "the payload exposes exactly the three camelCase keys"
        );
        assert_eq!(object[METADATA_LAYOUT_REVISION_KEY], serde_json::json!(7));
        assert_eq!(object[METADATA_INDICES_KEY], serde_json::json!([5, 6]));
        assert_eq!(
            object[METADATA_LABELS_KEY].as_array().map(Vec::len),
            Some(2)
        );
    }

    #[test]
    fn typescript_ipc_module_matches_the_rust_contract() {
        let source = TYPESCRIPT_IPC_SOURCE;
        assert!(source.contains(&format!(
            "export const GPU_NODE_BYTES = {};",
            std::mem::size_of::<GpuNode>()
        )));
        assert!(source.contains(&format!(
            "export const GPU_NODE_FLOATS = {GPU_NODE_FIELD_COUNT};"
        )));
        assert!(source.contains(&format!(
            "export const GPU_NODE_MAX_VISIBLE = {GPU_NODE_MAX_VISIBLE};"
        )));
        assert!(source.contains(&format!(
            "export const GPU_NODE_LABEL_FIELDS = {VISIBLE_LABEL_FIELD_COUNT};"
        )));
        assert!(source.contains(r#"export const GPU_NODE_LABEL_SEPARATOR = "\0";"#));

        let field_indices = [
            ("X", std::mem::offset_of!(GpuNode, x)),
            ("Y", std::mem::offset_of!(GpuNode, y)),
            ("Width", std::mem::offset_of!(GpuNode, w)),
            ("Height", std::mem::offset_of!(GpuNode, h)),
            ("Depth", std::mem::offset_of!(GpuNode, depth)),
            ("CategoryId", std::mem::offset_of!(GpuNode, category_id)),
            ("Flags", std::mem::offset_of!(GpuNode, flags)),
            ("Heat", std::mem::offset_of!(GpuNode, heat)),
        ];
        for (name, byte_offset) in field_indices {
            let float_index = byte_offset / std::mem::size_of::<f32>();
            assert!(
                source.contains(&format!("  {name} = {float_index},")),
                "GpuNodeField::{name} must stay at float index {float_index}"
            );
        }

        let flag_values = [
            ("Junk", GPU_FLAG_JUNK),
            ("Locked", GPU_FLAG_LOCKED),
            ("Directory", GPU_FLAG_DIRECTORY),
            ("MicroAggregate", GPU_FLAG_MICRO_AGGREGATE),
        ];
        for (name, value) in flag_values {
            assert!(
                source.contains(&format!("  {name} = {},", value as u32)),
                "GpuNodeFlag::{name} must stay at {value}"
            );
        }

        assert!(source.contains(&format!("{METADATA_LAYOUT_REVISION_KEY}: number;")));
        assert!(source.contains(&format!("{METADATA_INDICES_KEY}: number[];")));
        assert!(source.contains(&format!("{METADATA_LABELS_KEY}: string[];")));
        assert!(source.contains("function parseGpuNodeLabel("));
        assert!(source.contains("function isStaleLayoutRevision("));
    }
}
