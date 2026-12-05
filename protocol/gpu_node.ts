// CoreClean v1.0.0 — Binary IPC & WebGL2 Instance Node Layout (32 bytes)
export interface GpuNode {
  x: number;          // Normalized world X (0.0 .. 1.0)
  y: number;          // Normalized world Y (0.0 .. 1.0)
  w: number;          // Normalized width
  h: number;          // Normalized height
  depth: number;      // Directory hierarchy depth
  categoryId: number; // 0: System, 1: Apps, 2: User Data, 3: Media/Games
  flags: number;      // Bitmask -> 1: JUNK, 2: LOCKED, 4: DIRECTORY
  heat: number;       // 0.0 .. 1.0 thermal density
  export const GPU_NODE_STRIDE = 32;
}
