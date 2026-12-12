/**
 * Binary IPC layout constants matching the Rust `#[repr(C)] GpuNode` struct.
 * Each node occupies exactly 32 bytes (8 consecutive IEEE-754 float32 values).
 */
export const GPU_NODE_BYTES = 32;
export const GPU_NODE_FLOATS = 8;
export const GPU_NODE_MAX_VISIBLE = 20000;

export interface GpuNodeMetadataBuffers {
  layoutRevision: number;
  indices: number[];
  labels: string[];
}

export const enum GpuNodeField {
  X = 0,
  Y = 1,
  Width = 2,
  Height = 3,
  Depth = 4,
  CategoryId = 5,
  Flags = 6,
  Heat = 7,
}

export const enum GpuNodeFlag {
  Junk = 1,
  Locked = 2,
  Directory = 4,
  MicroAggregate = 16,
}

/**
 * Wraps a raw IPC ArrayBuffer from Tauri into a zero-copy Float32Array view.
 */
export function wrapGpuNodeBuffer(buffer: ArrayBuffer): Float32Array {
  if (buffer.byteLength % GPU_NODE_BYTES !== 0) {
    throw new Error(
      `Invalid GpuNode IPC buffer length ${buffer.byteLength}: expected a multiple of ${GPU_NODE_BYTES} bytes.`
    );
  }
  if (buffer.byteLength / GPU_NODE_BYTES > GPU_NODE_MAX_VISIBLE) {
    throw new Error(
      `Invalid GpuNode IPC buffer length ${buffer.byteLength}: maximum is ${GPU_NODE_MAX_VISIBLE} nodes.`
    );
  }
  return new Float32Array(buffer);
}

export function validateGpuNodeMetadataBuffers(
  nodeCount: number,
  metadata: GpuNodeMetadataBuffers
): void {
  const indexCount = Array.isArray(metadata?.indices) ? metadata.indices.length : "invalid";
  const labelCount = Array.isArray(metadata?.labels) ? metadata.labels.length : "invalid";
  if (
    !metadata ||
    !Number.isSafeInteger(metadata.layoutRevision) ||
    metadata.layoutRevision < 0 ||
    !Array.isArray(metadata.indices) ||
    !Array.isArray(metadata.labels) ||
    metadata.indices.length !== nodeCount ||
    metadata.labels.length !== nodeCount
  ) {
    throw new Error(
      `Invalid GPU metadata buffers: received ${indexCount} indices and ${labelCount} labels for ${nodeCount} nodes.`
    );
  }
  if (
    metadata.indices.some((index) => !Number.isSafeInteger(index) || index < 0) ||
    metadata.labels.some((label) => typeof label !== "string")
  ) {
    throw new Error("GPU metadata contains an invalid node index or label.");
  }
}
