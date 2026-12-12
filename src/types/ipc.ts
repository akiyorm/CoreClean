/**
 * Binary IPC layout constants matching the Rust `#[repr(C)] GpuNode` struct.
 * Each node occupies exactly 32 bytes (8 consecutive IEEE-754 float32 values).
 */
export const GPU_NODE_BYTES = 32;
export const GPU_NODE_FLOATS = 8;
export const GPU_NODE_MAX_VISIBLE = 20000;

/** Number of NUL-separated fields in one visible-node label. */
export const GPU_NODE_LABEL_FIELDS = 13;

/** Separator between the fields of one visible-node label. */
export const GPU_NODE_LABEL_SEPARATOR = "\0";

/** Category display names indexed by the `category_id` field. */
export const GPU_CATEGORY_NAMES = ["System", "Applications", "User Data", "Media"] as const;

/**
 * Canonical category hues. Keep in lockstep with the `category_color` branches of the
 * silicon fragment shader, which renders them through its muted gain/saturation knobs.
 */
export const GPU_CATEGORY_COLORS = ["#3b82f6", "#06b6d4", "#8855f7", "#ffb314"] as const;

/**
 * Muted-but-brighter accents for the small UI surfaces (hover tooltip, legend swatches):
 * the same hues as the die head at gain 0.92 / saturation 0.62.
 */
export const GPU_CATEGORY_ACCENT_COLORS = ["#4d75b7", "#379bac", "#7356b2", "#c9a044"] as const;

/** Returns the accent color of one `category_id`. */
export function categoryColorFor(categoryId: number): string {
  return GPU_CATEGORY_ACCENT_COLORS[categoryId] ?? GPU_CATEGORY_ACCENT_COLORS[2];
}

/** Returns the accent color of one category display name. */
export function categoryColorForName(name: string): string {
  const index = GPU_CATEGORY_NAMES.indexOf(name as (typeof GPU_CATEGORY_NAMES)[number]);
  return index >= 0 ? GPU_CATEGORY_ACCENT_COLORS[index] : GPU_CATEGORY_ACCENT_COLORS[2];
}

/** Snapshot comparison kinds carried by the label diff field. */
export const GPU_DIFF_KIND_NAMES = ["Unchanged", "Added", "Removed", "Grown", "Shrunk"] as const;

export interface GpuNodeMetadataBuffers {
  layoutRevision: number;
  indices: number[];
  labels: string[];
}

export interface DriveDisplayInfo {
  volume: string;
  model_code: string;
  title: string;
  total_bytes: number;
  free_bytes: number;
  file_system: string;
  drive_type: string;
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

export interface GpuNodeMetadata {
  name: string;
  sizeBytes: number;
  path: string;
  category: string;
  junk: boolean;
  reclaimable: boolean;
  isDirectory: boolean;
  isAggregate: boolean;
  parentNodeIndex: number;
  diffKind: number;
  deltaBytes: number;
  win32Protected: boolean;
  win32ProtectedFolder: boolean;
}

/**
 * Decodes one Rust-encoded visible-node label (`name\0size\0path\0category\0...`).
 *
 * Throws when the backend and renderer disagree about the field count, the flag
 * encoding, or the numeric ranges, so a contract drift can never reach the HUD.
 */
export function parseGpuNodeLabel(label: string, index: number): GpuNodeMetadata {
  const fields = label.split(GPU_NODE_LABEL_SEPARATOR);
  if (
    fields.length !== GPU_NODE_LABEL_FIELDS ||
    fields[0].length === 0 ||
    fields[2].length === 0 ||
    [...fields.slice(4, 8), fields[11], fields[12]].some((field) => field !== "0" && field !== "1")
  ) {
    throw new Error(`Invalid visible GPU metadata at index ${index}.`);
  }
  const sizeBytes = Number(fields[1]);
  const categoryId = Number(fields[3]);
  const parentNodeIndex = Number(fields[8]);
  const diffKind = Number(fields[9]);
  const deltaBytes = Number(fields[10]);
  if (
    !Number.isFinite(sizeBytes) ||
    sizeBytes < 0 ||
    !Number.isInteger(categoryId) ||
    categoryId < 0 ||
    categoryId > 3 ||
    !Number.isSafeInteger(parentNodeIndex) ||
    parentNodeIndex < 0 ||
    !Number.isInteger(diffKind) ||
    diffKind < 0 ||
    diffKind > 4 ||
    !Number.isSafeInteger(deltaBytes)
  ) {
    throw new Error(`Invalid visible GPU metadata values at index ${index}.`);
  }
  return {
    name: fields[0],
    sizeBytes,
    path: fields[2],
    category: GPU_CATEGORY_NAMES[categoryId],
    junk: fields[4] === "1",
    reclaimable: fields[5] === "1",
    isDirectory: fields[6] === "1",
    isAggregate: fields[7] === "1",
    parentNodeIndex,
    diffKind,
    deltaBytes,
    win32Protected: fields[11] === "1",
    win32ProtectedFolder: fields[12] === "1",
  };
}

/**
 * Returns `true` when a layout revision response no longer matches the revision a
 * request observed. Non-integer or negative revisions are rejected as malformed.
 */
export function isStaleLayoutRevision(requested: number, received: number): boolean {
  if (
    !Number.isSafeInteger(requested) ||
    !Number.isSafeInteger(received) ||
    requested < 0 ||
    received < 0
  ) {
    throw new Error(
      `Invalid GPU layout revision handshake: requested ${requested}, received ${received}.`
    );
  }
  return requested !== received;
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
