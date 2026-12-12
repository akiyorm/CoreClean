import { invoke } from "@tauri-apps/api/core";
import { FrameScheduler, JUNK_PULSE_INTERVAL_MS } from "./frame_scheduler";
import {
  GPU_NODE_FLOATS,
  isStaleLayoutRevision,
  parseGpuNodeLabel,
  validateGpuNodeMetadataBuffers,
  wrapGpuNodeBuffer,
} from "../types/ipc";
import type { DriveDisplayInfo, GpuNodeMetadata, GpuNodeMetadataBuffers } from "../types/ipc";

const BACKGROUND_VERTEX_SHADER_SOURCE = `#version 300 es
precision highp float;

const vec2 QUAD_POS[4] = vec2[4](
  vec2(-1.0, -1.0),
  vec2( 1.0, -1.0),
  vec2(-1.0,  1.0),
  vec2( 1.0,  1.0)
);

out vec2 v_uv;

void main() {
  vec2 pos = QUAD_POS[gl_VertexID];
  v_uv = pos * 0.5 + 0.5;
  gl_Position = vec4(pos, 0.0, 1.0);
}
`;

const BACKGROUND_FRAGMENT_SHADER_SOURCE = `#version 300 es
precision highp float;

in vec2 v_uv;
uniform vec2 u_resolution;
uniform vec2 u_camera_center;
uniform float u_time;
uniform float u_discharge_age;
uniform float u_aspect_ratio;
uniform float u_zoom;
uniform float u_storage_style;
uniform vec4 u_usb_treemap_bounds;
uniform int u_usb_label_chars0[12];
uniform int u_usb_label_chars1[12];
uniform vec2 u_usb_label_lengths;
uniform float u_storage_board;
uniform float u_pitch;
uniform float u_yaw;

out vec4 out_color;

float gridLine(vec2 coord, float spacing, float thickness) {
  vec2 p = coord / spacing;
  vec2 grid = abs(fract(p - 0.5) - 0.5) / fwidth(p);
  float line = min(grid.x, grid.y);
  return 1.0 - smoothstep(0.0, thickness, line);
}

float trace(vec2 uv, vec2 start, vec2 finish, float width) {
  vec2 segment = finish - start;
  float t = clamp(dot(uv - start, segment) / max(dot(segment, segment), 0.0001), 0.0, 1.0);
  return 1.0 - smoothstep(width, width * 2.0, length(uv - (start + segment * t)));
}

float boxDistance(vec2 p, vec2 lower, vec2 upper) {
  vec2 center = (lower + upper) * 0.5;
  vec2 halfSize = (upper - lower) * 0.5;
  vec2 d = abs(p - center) - halfSize;
  return length(max(d, 0.0)) + min(max(d.x, d.y), 0.0);
}

float roundedBoxDistance(vec2 p, vec2 lower, vec2 upper, float radius) {
  vec2 center = (lower + upper) * 0.5;
  vec2 halfSize = (upper - lower) * 0.5 - vec2(radius);
  vec2 d = abs(p - center) - halfSize;
  return length(max(d, 0.0)) + min(max(d.x, d.y), 0.0) - radius;
}

float boxFill(float distanceToBox) {
  return 1.0 - smoothstep(-0.0015, 0.0015, distanceToBox);
}

// Dot-matrix stencil glyphs for the laser-stamped USB chip label. Bit index is
// row * 5 + column counted from the top-left cell; entry 0 is blank.
const uint USB_LABEL_GLYPHS[17] = uint[17](
  0u, 0x1d18c631u, 0x1f07043eu, 0x1f17c62fu,
  0x00003800u, 0x1d3ae62eu, 0x1c4210c4u, 0x3e17420fu,
  0x1f07420fu, 0x108fa529u, 0x1f083c3fu, 0x1d18bc2eu,
  0x0422221fu, 0x1d17462eu, 0x1d0f462eu, 0x231fc62eu,
  0x2318d771u
);

// Rasterises one stencil line of the chip label. "origin" is the top-left corner
// of the first character cell and "count" the number of glyph slots to draw.
float usbStencilLine(
  vec2 p,
  vec2 origin,
  vec2 cellSize,
  float advance,
  float count,
  int lineIndex,
  float aa
) {
  float mask = 0.0;
  for (int slot = 0; slot < 12; slot++) {
    if (float(slot) >= count) {
      break;
    }
    int glyph = lineIndex == 0 ? u_usb_label_chars0[slot] : u_usb_label_chars1[slot];
    if (glyph <= 0) {
      continue;
    }
    vec2 local = (p - origin - vec2(float(slot) * advance, 0.0)) / cellSize;
    if (local.x < 0.0 || local.y < 0.0 || local.x >= 1.0 || local.y >= 1.0) {
      continue;
    }
    vec2 grid = local * vec2(5.0, 6.0);
    vec2 cell = floor(grid);
    uint bits = USB_LABEL_GLYPHS[glyph];
    if (((bits >> uint(cell.y * 5.0 + cell.x)) & 1u) == 0u) {
      continue;
    }
    float dotDistance = length(fract(grid) - 0.5) - 0.3;
    mask = max(mask, 1.0 - smoothstep(-aa, aa, dotDistance));
  }
  return mask;
}

float boxStroke(float distanceToBox, float thickness) {
  return 1.0 - smoothstep(thickness, thickness * 2.0, abs(distanceToBox));
}

float strokeMask(float signedDistance, float halfWidthPx) {
  float aa = max(fwidth(signedDistance), 0.7);
  return 1.0 - smoothstep(halfWidthPx - aa, halfWidthPx + aa, abs(signedDistance));
}

float fillMask(float signedDistance) {
  float aa = max(fwidth(signedDistance), 0.7);
  return 1.0 - smoothstep(-aa, aa, signedDistance);
}

float ellipseDistance(vec2 q, vec2 radii) {
  return (length(q / radii) - 1.0) * min(radii.x, radii.y);
}

void main() {
  vec2 px = v_uv * u_resolution;
  vec2 centerOffset = (px - 0.5 * u_resolution) / max(u_resolution.y, 1.0);
  vec2 screenUv = vec2(v_uv.x, 1.0 - v_uv.y);
  vec2 viewportPos = vec2(
    (screenUv.x - 0.5) * u_aspect_ratio,
    0.5 - screenUv.y
  ) / u_zoom;
  float cos_yaw = cos(u_yaw);
  float sin_yaw = sin(u_yaw);
  float cos_pitch = max(cos(u_pitch), 0.0001);
  vec2 worldOffset = vec2(
    cos_yaw * viewportPos.x + sin_yaw * viewportPos.y / cos_pitch,
    -sin_yaw * viewportPos.x + cos_yaw * viewportPos.y / cos_pitch
  );
  vec2 worldPos = u_camera_center + vec2(worldOffset.x, -worldOffset.y);
  vec3 color = mix(
    vec3(0.031, 0.043, 0.078),
    vec3(0.043, 0.055, 0.098),
    exp(-2.4 * dot(centerOffset, centerOffset))
  );
  float minorGrid = gridLine(px, 48.0, 1.0);
  float majorGrid = gridLine(px, 192.0, 1.15);
  color += vec3(0.055, 0.070, 0.115) * minorGrid * 0.12;
  color += vec3(0.085, 0.105, 0.165) * majorGrid * 0.14;
  if (u_storage_board > 0.001) {
    // Storage styles: 1 = M.2 SSD board, 2 = USB flash body, 3 = 3.5" HDD chassis.
    vec3 steelOuter = vec3(0.482, 0.576, 0.722);
    vec3 steelInner = vec3(0.306, 0.396, 0.541);
    vec3 pcbFill = vec3(0.041, 0.059, 0.098);
    vec3 padFill = vec3(0.055, 0.078, 0.118);
    vec3 goldRim = vec3(0.918, 0.702, 0.031);
    vec3 goldTint = vec3(0.851, 0.608, 0.149);
    vec3 slateChip = vec3(0.118, 0.227, 0.373);
    vec3 boardColor = color;

    if (u_storage_style < 1.5) {
      // M.2 NVMe 2280 blueprint, 1000 x 320 design space.
      vec2 p = worldPos * 180.0 + vec2(488.0, 70.0);
      float body = boxDistance(p, vec2(0.0, 0.0), vec2(930.0, 320.0));
      body = max(body, -(length(p - vec2(0.0, 160.0)) - 38.0));
      float tabTop = boxDistance(p, vec2(930.0, 22.0), vec2(1000.0, 72.0));
      float tabMid = boxDistance(p, vec2(930.0, 92.0), vec2(1000.0, 236.0));
      float tabLow = boxDistance(p, vec2(930.0, 256.0), vec2(1000.0, 304.0));
      float ssd = min(min(body, tabTop), min(tabMid, tabLow));
      boardColor = mix(boardColor, pcbFill, fillMask(ssd) * 0.94);
      boardColor += steelOuter * strokeMask(ssd, 0.85);
      boardColor += steelInner * strokeMask(ssd + 7.0, 0.55) * 0.92;

      float goldFill = 0.0;
      float goldEdge = 0.0;
      for (int pad = 0; pad < 5; pad++) {
        float padY = 24.5 + float(pad) * 10.0;
        float padDistance = boxDistance(p, vec2(933.0, padY), vec2(998.0, padY + 6.5));
        goldFill += fillMask(padDistance);
        goldEdge += strokeMask(padDistance, 0.55);
      }
      for (int pad = 0; pad < 11; pad++) {
        float padY = 100.0 + float(pad) * 12.0;
        float padDistance = boxDistance(p, vec2(933.0, padY), vec2(998.0, padY + 7.0));
        goldFill += fillMask(padDistance);
        goldEdge += strokeMask(padDistance, 0.55);
      }
      for (int pad = 0; pad < 3; pad++) {
        float padY = 263.0 + float(pad) * 13.0;
        float padDistance = boxDistance(p, vec2(933.0, padY), vec2(998.0, padY + 7.0));
        goldFill += fillMask(padDistance);
        goldEdge += strokeMask(padDistance, 0.55);
      }
      boardColor = mix(boardColor, goldTint, clamp(goldFill, 0.0, 1.0) * 0.55);
      boardColor += goldRim * clamp(goldEdge, 0.0, 1.0) * 0.78;

      float mountA = boxDistance(p, vec2(28.0, 46.0), vec2(66.0, 86.0));
      float mountB = boxDistance(p, vec2(28.0, 234.0), vec2(66.0, 274.0));
      float mounts = min(mountA, mountB);
      boardColor = mix(boardColor, padFill, fillMask(mounts) * 0.85);
      boardColor += steelInner * strokeMask(mounts, 0.6) * 0.85;
      boardColor += steelInner * strokeMask(mounts + 4.0, 0.45) * 0.55;

      float nandLeft = boxDistance(p, vec2(114.0, 64.0), vec2(368.0, 256.0));
      boardColor = mix(boardColor, slateChip, fillMask(nandLeft) * 0.5);
      boardColor += steelOuter * strokeMask(nandLeft, 0.8);
      boardColor += steelInner * strokeMask(nandLeft + 6.0, 0.55) * 0.9;

      float nandCenter = boxDistance(p, vec2(456.0, 64.0), vec2(700.0, 256.0));
      boardColor = mix(boardColor, slateChip, fillMask(nandCenter) * 0.42);
      boardColor += steelOuter * strokeMask(nandCenter, 0.8);
      boardColor += steelInner * strokeMask(nandCenter + 6.0, 0.55) * 0.9;

      float pinFill = 0.0;
      float pinEdge = 0.0;
      for (int pin = 0; pin < 12; pin++) {
        float pinY = 92.0 + float(pin) * 11.5;
        float pinLeft = boxDistance(p, vec2(88.0, pinY), vec2(106.0, pinY + 5.5));
        float pinRight = boxDistance(p, vec2(376.0, pinY), vec2(394.0, pinY + 5.5));
        float pinCenter = boxDistance(p, vec2(428.0, pinY), vec2(446.0, pinY + 5.5));
        pinFill += fillMask(pinLeft) + fillMask(pinRight) + fillMask(pinCenter);
        pinEdge += strokeMask(pinLeft, 0.4) + strokeMask(pinRight, 0.4)
          + strokeMask(pinCenter, 0.4);
      }
      boardColor = mix(boardColor, vec3(0.145, 0.196, 0.275), clamp(pinFill, 0.0, 1.0) * 0.85);
      boardColor += steelInner * clamp(pinEdge, 0.0, 1.0) * 0.55;

      float controller = boxDistance(p, vec2(740.0, 64.0), vec2(796.0, 122.0));
      float auxChip = boxDistance(p, vec2(810.0, 90.0), vec2(842.0, 122.0));
      boardColor = mix(boardColor, padFill, fillMask(min(controller, auxChip)) * 0.85);
      boardColor += steelOuter * strokeMask(controller, 0.65) * 0.9;
      boardColor += steelOuter * strokeMask(auxChip, 0.65) * 0.9;
      boardColor += steelInner * strokeMask(controller + 5.0, 0.45) * 0.6;
      boardColor += steelInner * strokeMask(auxChip + 4.0, 0.45) * 0.6;

      float dram = boxDistance(p, vec2(732.0, 152.0), vec2(884.0, 256.0));
      boardColor = mix(boardColor, slateChip, fillMask(dram) * 0.42);
      boardColor += steelOuter * strokeMask(dram, 0.8);
      boardColor += steelInner * strokeMask(dram + 6.0, 0.55) * 0.9;
    } else if (u_storage_style < 2.5) {
      // USB Type-A flash drive blueprint, 1000 x 340 design space.
      vec2 p = worldPos * 248.0 + vec2(471.0, 46.0);
      vec2 ringCenter = vec2(918.0, 170.0);
      float plug = boxDistance(p, vec2(0.0, 65.0), vec2(265.0, 275.0));
      float housing = boxDistance(p, vec2(248.0, 16.0), vec2(918.0, 324.0));
      float ringOuter = ellipseDistance(p - ringCenter, vec2(82.0, 154.0));
      float ring = max(ringOuter, 918.0 - p.x);
      ring = max(ring, -ellipseDistance(p - ringCenter, vec2(56.0, 128.0)));
      float usb = min(min(plug, housing), ring);
      boardColor = mix(boardColor, pcbFill, fillMask(usb) * 0.94);
      boardColor = mix(boardColor, vec3(0.075, 0.092, 0.122), fillMask(plug) * 0.8);
      boardColor += steelOuter * strokeMask(usb, 0.85);
      boardColor += steelInner * strokeMask(usb + 7.0, 0.55) * 0.9;
      boardColor += steelInner * strokeMask(plug + 4.0, 0.55) * 0.85;

      float holeA = boxDistance(p, vec2(102.0, 94.0), vec2(138.0, 134.0));
      float holeB = boxDistance(p, vec2(102.0, 206.0), vec2(138.0, 246.0));
      float holeC = boxDistance(p, vec2(165.0, 102.0), vec2(179.0, 126.0));
      float holeD = boxDistance(p, vec2(165.0, 214.0), vec2(179.0, 238.0));
      float holes = min(min(holeA, holeB), min(holeC, holeD));
      boardColor = mix(boardColor, vec3(0.010, 0.017, 0.029), fillMask(holes) * 0.95);
      boardColor += steelInner * strokeMask(holes, 0.55) * 0.9;
      boardColor += steelInner * strokeMask(holes + 4.0, 0.45) * 0.7;

      float collar = boxDistance(p, vec2(248.0, 16.0), vec2(274.0, 324.0));
      boardColor += steelInner * strokeMask(collar, 0.5) * 0.85;
      float divider = boxDistance(p, vec2(912.0, 42.0), vec2(924.0, 298.0));
      boardColor += steelInner * strokeMask(divider, 0.5) * 0.8;
      float rails = min(
        boxDistance(p, vec2(248.0, 16.0), vec2(918.0, 42.0)),
        boxDistance(p, vec2(248.0, 298.0), vec2(918.0, 324.0))
      );
      boardColor += steelInner * strokeMask(rails, 0.5) * 0.8;
      float cavity = boxDistance(p, vec2(278.0, 46.0), vec2(912.0, 294.0));
      boardColor += steelInner * strokeMask(cavity, 0.5) * 0.55;

      // QFP logic chip and PCB traces. The treemap edges come from the live node
      // bounds uniform, so the traces always land on the real Flash block edges;
      // the plug junction (255) and the housing inner floor (317) are fixed.
      float plugInnerX = 255.0;
      float treemapLeftX = u_usb_treemap_bounds.x;
      float treemapBottomY = u_usb_treemap_bounds.w;

      vec3 chipFrame = vec3(0.416, 0.522, 0.690);
      vec3 chipWire = vec3(0.290, 0.376, 0.522);
      vec3 chipFill = vec3(0.078, 0.080, 0.130);
      vec3 chipModule = vec3(0.290, 0.247, 0.400);
      vec3 chipDeep = vec3(0.227, 0.196, 0.322);
      vec3 chipAmber = vec3(0.561, 0.471, 0.337);

      // 108 x 108 body centred on (376, 166) with four concentric outline frames
      // at 2.8 unit steps.
      float chipBody = boxDistance(p, vec2(322.0, 112.0), vec2(430.0, 220.0));
      boardColor = mix(boardColor, chipFill, fillMask(chipBody) * 0.92);
      boardColor += chipFrame * strokeMask(chipBody, 0.55);
      boardColor += chipFrame * strokeMask(chipBody + 2.8, 0.5) * 0.8;
      boardColor += chipFrame * strokeMask(chipBody + 5.6, 0.5) * 0.65;
      boardColor += chipFrame * strokeMask(chipBody + 8.4, 0.5) * 0.5;

      // 15 thin SMD pins per edge: 7.05 unit pitch, 7 units long, tips on
      // x = 315 / 437 and y = 105 / 227.
      float chipPins = 0.0;
      for (int pin = 0; pin < 15; pin++) {
        float pinX = 328.5 + float(pin) * 7.05;
        chipPins += strokeMask(
          boxDistance(p, vec2(pinX - 0.72, 105.0), vec2(pinX + 0.72, 112.0)), 0.35
        );
        chipPins += strokeMask(
          boxDistance(p, vec2(pinX - 0.72, 220.0), vec2(pinX + 0.72, 227.0)), 0.35
        );
      }
      for (int pin = 0; pin < 15; pin++) {
        float pinY = 118.5 + float(pin) * 7.05;
        chipPins += strokeMask(
          boxDistance(p, vec2(315.0, pinY - 0.72), vec2(322.0, pinY + 0.72)), 0.35
        );
        chipPins += strokeMask(
          boxDistance(p, vec2(430.0, pinY - 0.72), vec2(437.0, pinY + 0.72)), 0.35
        );
      }
      boardColor += chipWire * clamp(chipPins, 0.0, 1.0) * 0.85;

      // Silicon die, top left: divided column with three stacked blocks.
      float dieTopLeft = boxDistance(p, vec2(335.2, 125.2), vec2(357.3, 164.3));
      boardColor += chipFrame * strokeMask(dieTopLeft, 0.35) * 0.55;
      float stackTop = boxDistance(p, vec2(336.9, 128.6), vec2(355.6, 139.65));
      float stackMid = boxDistance(p, vec2(336.9, 142.2), vec2(355.6, 152.4));
      float stackLow = boxDistance(p, vec2(336.9, 154.95), vec2(355.6, 162.6));
      boardColor = mix(boardColor, chipWire, fillMask(stackTop) * 0.7);
      boardColor = mix(boardColor, chipAmber, fillMask(stackMid) * 0.8);
      boardColor = mix(boardColor, chipModule, fillMask(stackLow) * 0.75);
      boardColor += chipFrame * strokeMask(min(min(stackTop, stackMid), stackLow), 0.3) * 0.5;

      float amberDotA = boxDistance(p, vec2(361.55, 128.6), vec2(365.8, 132.75));
      float amberDotB = boxDistance(p, vec2(361.55, 136.25), vec2(365.8, 140.5));
      boardColor = mix(boardColor, chipAmber, fillMask(min(amberDotA, amberDotB)) * 0.85);

      // Silicon die, top right: register block split by thin wire lines.
      float registerBlock = boxDistance(p, vec2(373.45, 125.2), vec2(420.2, 162.6));
      boardColor += chipFrame * strokeMask(registerBlock, 0.35) * 0.6;
      float registerLines = 0.0;
      for (int row = 1; row < 4; row++) {
        float rowY = 125.2 + float(row) * 9.35;
        registerLines += strokeMask(
          boxDistance(p, vec2(373.45, rowY - 0.4), vec2(420.2, rowY + 0.4)), 0.3
        );
      }
      for (int column = 1; column < 3; column++) {
        float columnX = 373.45 + float(column) * 15.5833;
        registerLines += strokeMask(
          boxDistance(p, vec2(columnX - 0.4, 125.2), vec2(columnX + 0.4, 162.6)), 0.3
        );
      }
      boardColor += chipWire * clamp(registerLines, 0.0, 1.0) * 0.6;

      // Silicon die, bottom left: dark module block with three via dots, and three
      // amber bars directly underneath.
      float moduleBlock = boxDistance(p, vec2(339.45, 169.4), vec2(370.9, 200.85));
      boardColor = mix(boardColor, chipDeep, fillMask(moduleBlock) * 0.8);
      boardColor += chipFrame * strokeMask(moduleBlock, 0.35) * 0.55;
      float moduleDots = 0.0;
      for (int dot = 0; dot < 3; dot++) {
        vec2 dotCenter = vec2(343.7, 176.2 + float(dot) * 11.05);
        moduleDots += strokeMask(ellipseDistance(p - dotCenter, vec2(1.6, 1.6)), 0.5);
      }
      boardColor += chipFrame * clamp(moduleDots, 0.0, 1.0) * 0.9;

      float amberBarA = boxDistance(p, vec2(339.45, 204.25), vec2(347.95, 209.35));
      float amberBarB = boxDistance(p, vec2(350.5, 204.25), vec2(359.0, 209.35));
      float amberBarC = boxDistance(p, vec2(361.55, 204.25), vec2(370.05, 209.35));
      boardColor = mix(
        boardColor, chipAmber, fillMask(min(min(amberBarA, amberBarB), amberBarC)) * 0.85
      );

      // Silicon die, bottom right: 6 x 6 cell wire grid.
      float chipGrid = 0.0;
      for (int line = 0; line <= 6; line++) {
        float gridX = 376.0 + float(line) * 7.3667;
        float gridY = 167.7 + float(line) * 6.9417;
        chipGrid += strokeMask(
          boxDistance(p, vec2(gridX - 0.4, 167.7), vec2(gridX + 0.4, 209.35)), 0.3
        );
        chipGrid += strokeMask(
          boxDistance(p, vec2(376.0, gridY - 0.4), vec2(420.2, gridY + 0.4)), 0.3
        );
      }
      boardColor += chipWire * clamp(chipGrid, 0.0, 1.0) * 0.55;

      // Laser-stamped package label laid over the uniform cell matrix:
      // "USB-{TOTAL_MB}M" above "{YY}{WW}A". The stamp fades out once the glyph
      // columns drop below a few pixels so the overview stays clean.
      vec2 labelCenter = vec2(384.0, 180.0);
      vec2 labelCell = vec2(4.2, 4.9);
      float labelAdvance = 5.2;
      float labelGap = 7.4;
      float labelPixel = max(fwidth(p).x, fwidth(p).y);
      float labelFade = smoothstep(3.2, 6.5, labelCell.y / max(labelPixel, 0.0001));
      float labelAA = clamp(labelPixel / labelCell.x, 0.02, 0.25);
      float label0 = u_usb_label_lengths.x;
      float label1 = u_usb_label_lengths.y;
      float chipLabel = 0.0;
      if (label0 > 0.0) {
        vec2 origin = vec2(
          labelCenter.x - label0 * labelAdvance * 0.5,
          labelCenter.y - labelGap * 0.5 - labelCell.y * 0.5
        );
        chipLabel = max(
          chipLabel, usbStencilLine(p, origin, labelCell, labelAdvance, label0, 0, labelAA)
        );
      }
      if (label1 > 0.0) {
        vec2 origin = vec2(
          labelCenter.x - label1 * labelAdvance * 0.5,
          labelCenter.y + labelGap * 0.5 - labelCell.y * 0.5
        );
        chipLabel = max(
          chipLabel, usbStencilLine(p, origin, labelCell, labelAdvance, label1, 1, labelAA)
        );
      }
      boardColor += chipFrame * chipLabel * labelFade;

      // Left bus: 11 middle pins fan out to the plug junction. The upper three
      // break 45 degrees up at x = 288, the middle five run straight, the lower
      // three break 45 degrees down. Every run ends exactly on x = 255.
      float leftBus = 0.0;
      for (int trace = 0; trace < 11; trace++) {
        int pin = trace + 2;
        float pinY = 118.5 + float(pin) * 7.05;
        float shiftY = 0.0;
        if (pin <= 4) {
          shiftY = -10.0;
        }
        if (pin >= 10) {
          shiftY = 10.0;
        }
        float runEnd = shiftY == 0.0 ? 315.0 : 278.0;
        leftBus += strokeMask(
          boxDistance(p, vec2(plugInnerX, pinY + shiftY - 0.9), vec2(runEnd, pinY + shiftY + 0.9)),
          0.4
        );
        if (shiftY != 0.0) {
          leftBus += strokeMask(
            boxDistance(p, vec2(288.0, pinY - 0.9), vec2(315.0, pinY + 0.9)), 0.4
          );
          vec2 leftDiagDirection = normalize(vec2(-10.0, shiftY));
          vec2 leftDiagPerp = vec2(-leftDiagDirection.y, leftDiagDirection.x);
          vec2 leftDiagMid = vec2(283.0, pinY + shiftY * 0.5);
          vec2 leftDiagLocal = vec2(
            dot(p - leftDiagMid, leftDiagDirection),
            dot(p - leftDiagMid, leftDiagPerp)
          );
          leftBus += strokeMask(
            boxDistance(leftDiagLocal, vec2(-7.07, -0.9), vec2(7.07, 0.9)), 0.4
          );
        }
      }
      boardColor += chipWire * clamp(leftBus, 0.0, 1.0) * 0.85;

      // Right bus: 13 pins fan out straight into the treemap left edge with the
      // same up / straight / down symmetry, breaking at x = 464.
      float rightBus = 0.0;
      for (int trace = 0; trace < 13; trace++) {
        int pin = trace + 1;
        float pinY = 118.5 + float(pin) * 7.05;
        float shiftY = 0.0;
        if (pin <= 3) {
          shiftY = -10.0;
        }
        if (pin >= 11) {
          shiftY = 10.0;
        }
        float runStart = shiftY == 0.0 ? 437.0 : 474.0;
        rightBus += strokeMask(
          boxDistance(p, vec2(runStart, pinY + shiftY - 0.9), vec2(treemapLeftX, pinY + shiftY + 0.9)),
          0.4
        );
        if (shiftY != 0.0) {
          rightBus += strokeMask(
            boxDistance(p, vec2(437.0, pinY - 0.9), vec2(464.0, pinY + 0.9)), 0.4
          );
          vec2 rightDiagDirection = normalize(vec2(10.0, shiftY));
          vec2 rightDiagPerp = vec2(-rightDiagDirection.y, rightDiagDirection.x);
          vec2 rightDiagMid = vec2(469.0, pinY + shiftY * 0.5);
          vec2 rightDiagLocal = vec2(
            dot(p - rightDiagMid, rightDiagDirection),
            dot(p - rightDiagMid, rightDiagPerp)
          );
          rightBus += strokeMask(
            boxDistance(rightDiagLocal, vec2(-7.07, -0.9), vec2(7.07, 0.9)), 0.4
          );
        }
      }
      boardColor += chipWire * clamp(rightBus, 0.0, 1.0) * 0.85;

      // Bottom bus: four pins drop straight onto the housing inner floor (317);
      // the next five stay inside the cavity (272 .. 286), turn 90 degrees right,
      // then turn 90 degrees up into the treemap bottom edge.
      float bottomBus = 0.0;
      for (int wire = 0; wire < 9; wire++) {
        float pinX = 328.5 + float(wire + 1) * 7.05;
        if (wire < 4) {
          bottomBus += strokeMask(
            boxDistance(p, vec2(pinX - 0.9, 227.0), vec2(pinX + 0.9, 317.0)), 0.4
          );
        } else {
          float laneY = 272.0 + float(wire - 4) * 3.5;
          float targetX = 548.0 + float(wire - 4) * 9.0;
          bottomBus += strokeMask(
            boxDistance(p, vec2(pinX - 0.9, 227.0), vec2(pinX + 0.9, laneY + 0.9)), 0.4
          );
          bottomBus += strokeMask(
            boxDistance(p, vec2(pinX - 0.9, laneY - 0.9), vec2(targetX + 0.9, laneY + 0.9)), 0.4
          );
          bottomBus += strokeMask(
            boxDistance(p, vec2(targetX - 0.9, treemapBottomY), vec2(targetX + 0.9, laneY + 0.9)),
            0.4
          );
        }
      }
      boardColor += chipWire * clamp(bottomBus, 0.0, 1.0) * 0.85;
    }

    if (u_storage_style >= 2.5) {
      // 3.5" HDD top view, 1000 x 660 design space, following the approved sketch:
      // treemap window on the left, platter on the right, actuator arm below it.
      vec2 p = worldPos * 248.0 + vec2(104.0, 232.0);
      vec2 platterCenter = vec2(690.0, 338.0);
      vec2 radial = p - platterCenter;
      float platterRadius = length(radial);

      float chassis = roundedBoxDistance(p, vec2(10.0, 10.0), vec2(990.0, 650.0), 22.0);
      boardColor = mix(boardColor, pcbFill, fillMask(chassis) * 0.94);
      boardColor += steelOuter * strokeMask(chassis, 0.9);
      boardColor += steelInner * strokeMask(chassis + 14.0, 0.5) * 0.55;

      float platterRim = platterRadius - 254.0;
      float platterRimInner = platterRadius - 243.0;
      float platterRing = platterRadius - 200.0;
      boardColor += steelOuter * strokeMask(platterRim, 0.85);
      boardColor += steelInner * strokeMask(platterRimInner, 0.45) * 0.7;
      boardColor += steelInner * strokeMask(platterRing, 0.5) * 0.35;

      float hubOuter = platterRadius - 82.0;
      float hubRing = platterRadius - 56.0;
      float hubCenter = platterRadius - 20.0;
      boardColor = mix(boardColor, padFill, fillMask(hubOuter) * 0.5);
      boardColor += steelOuter * strokeMask(hubOuter, 0.75);
      boardColor += steelInner * strokeMask(hubRing, 0.5) * 0.8;
      boardColor = mix(boardColor, vec3(0.012, 0.020, 0.033), fillMask(hubCenter) * 0.9);
      boardColor += steelInner * strokeMask(hubCenter, 0.5) * 0.7;

      float clampScrews = min(
        min(length(radial - vec2(42.0, 42.0)), length(radial - vec2(-42.0, 42.0))),
        min(length(radial - vec2(42.0, -42.0)), length(radial - vec2(-42.0, -42.0)))
      ) - 9.0;
      boardColor = mix(boardColor, padFill, fillMask(clampScrews) * 0.6);
      boardColor += steelInner * strokeMask(clampScrews, 0.45) * 0.85;

      vec2 pivot = vec2(428.0, 521.0);
      vec2 armDirection = normalize(vec2(176.0, -124.0));
      vec2 armLocal = vec2(
        dot(p - pivot, armDirection),
        dot(p - pivot, vec2(-armDirection.y, armDirection.x))
      );
      float armBase = boxDistance(armLocal, vec2(0.0, -15.0), vec2(86.0, 15.0));
      float armTip = boxDistance(armLocal, vec2(70.0, -9.0), vec2(196.0, 9.0));
      float armBody = min(armBase, armTip);
      float armHead = length(armLocal - vec2(206.0, 0.0)) - 15.0;
      float pivotHousing = length(p - pivot) - 40.0;
      float actuator = min(min(armBody, armHead), pivotHousing);
      boardColor = mix(boardColor, vec3(0.052, 0.070, 0.100), fillMask(actuator) * 0.9);
      boardColor += steelOuter * strokeMask(armBody, 0.6);
      boardColor += steelOuter * strokeMask(armHead, 0.55);
      boardColor += steelOuter * strokeMask(pivotHousing, 0.7);
      boardColor += steelInner * strokeMask(pivotHousing + 10.0, 0.45) * 0.7;

      vec2 pivotScrewA = pivot + vec2(-19.0, -6.0);
      vec2 pivotScrewB = pivot + vec2(19.0, -6.0);
      vec2 pivotScrewC = pivot + vec2(0.0, 21.0);
      float pivotScrews = min(
        length(p - pivotScrewA),
        min(length(p - pivotScrewB), length(p - pivotScrewC))
      ) - 7.0;
      boardColor = mix(boardColor, padFill, fillMask(pivotScrews) * 0.7);
      boardColor += steelInner * strokeMask(pivotScrews, 0.45) * 0.8;

      float actuatorBracket = roundedBoxDistance(p, vec2(343.0, 528.0), vec2(486.0, 624.0), 24.0);
      boardColor += steelInner * strokeMask(actuatorBracket, 0.5) * 0.6;

      float dataWindow = roundedBoxDistance(p, vec2(78.0, 206.0), vec2(378.0, 506.0), 6.0);
      boardColor = mix(boardColor, vec3(0.030, 0.042, 0.062), fillMask(dataWindow) * 0.35);
      boardColor += steelOuter * strokeMask(dataWindow, 0.85);
      boardColor += steelInner * strokeMask(dataWindow - 5.0, 0.45) * 0.7;

      float screwTopLeft = length(p - vec2(40.0, 28.0)) - 16.0;
      float screwTopRight = length(p - vec2(957.0, 28.0)) - 16.0;
      float screwBottomLeft = length(p - vec2(40.0, 629.0)) - 16.0;
      float screwBottomRight = length(p - vec2(957.0, 629.0)) - 16.0;
      float screws = min(
        min(screwTopLeft, screwTopRight),
        min(screwBottomLeft, screwBottomRight)
      );
      boardColor = mix(boardColor, padFill, fillMask(screws) * 0.9);
      boardColor += steelOuter * strokeMask(screws, 0.55) * 0.9;
      boardColor += steelInner * strokeMask(screws + 6.0, 0.4) * 0.7;

      float slotTopLeft = min(
        boxDistance(p, vec2(29.0, 26.5), vec2(51.0, 29.5)),
        boxDistance(p, vec2(38.5, 17.0), vec2(41.5, 39.0))
      );
      float slotTopRight = min(
        boxDistance(p, vec2(946.0, 26.5), vec2(968.0, 29.5)),
        boxDistance(p, vec2(955.5, 17.0), vec2(958.5, 39.0))
      );
      float slotBottomLeft = min(
        boxDistance(p, vec2(29.0, 627.5), vec2(51.0, 630.5)),
        boxDistance(p, vec2(38.5, 618.0), vec2(41.5, 640.0))
      );
      float slotBottomRight = min(
        boxDistance(p, vec2(946.0, 627.5), vec2(968.0, 630.5)),
        boxDistance(p, vec2(955.5, 618.0), vec2(958.5, 640.0))
      );
      float screwSlots = min(
        min(slotTopLeft, slotTopRight),
        min(slotBottomLeft, slotBottomRight)
      );
      boardColor += steelInner * strokeMask(screwSlots, 0.4) * 0.85;

      // SATA data and power edge connector, styled after the M.2 gold pads so the
      // drive reads as the same hardware family as the SSD board.
      float connectorBay = roundedBoxDistance(p, vec2(56.0, 594.0), vec2(330.0, 644.0), 8.0);
      boardColor = mix(boardColor, padFill, fillMask(connectorBay) * 0.92);
      boardColor += steelOuter * strokeMask(connectorBay, 0.65);
      boardColor += steelInner * strokeMask(connectorBay + 5.0, 0.4) * 0.6;

      float goldFill = 0.0;
      float goldEdge = 0.0;
      for (int pad = 0; pad < 7; pad++) {
        float padX = 72.0 + float(pad) * 18.0;
        float padDistance = boxDistance(p, vec2(padX, 606.0), vec2(padX + 11.0, 630.0));
        goldFill += fillMask(padDistance);
        goldEdge += strokeMask(padDistance, 0.55);
      }
      for (int pad = 0; pad < 5; pad++) {
        float padX = 216.0 + float(pad) * 20.0;
        float padDistance = boxDistance(p, vec2(padX, 602.0), vec2(padX + 14.0, 634.0));
        goldFill += fillMask(padDistance);
        goldEdge += strokeMask(padDistance, 0.55);
      }
      boardColor = mix(boardColor, goldTint, clamp(goldFill, 0.0, 1.0) * 0.55);
      boardColor += goldRim * clamp(goldEdge, 0.0, 1.0) * 0.78;

      float barcodeStrip = 0.0;
      for (int bar = 0; bar < 6; bar++) {
        float barX = 372.0 + float(bar) * 7.2;
        barcodeStrip += fillMask(boxDistance(p, vec2(barX, 632.0), vec2(barX + 3.4, 646.0)));
      }
      boardColor = mix(boardColor, steelInner, clamp(barcodeStrip, 0.0, 1.0) * 0.75);

      float ventSlot = roundedBoxDistance(p, vec2(540.0, 632.0), vec2(950.0, 646.0), 6.0);
      boardColor += steelInner * strokeMask(ventSlot, 0.5) * 0.7;
    }

    color = mix(color, boardColor, u_storage_board);
  }

  if (u_storage_board <= 0.001) {
    const vec2 PACKAGE_MIN = vec2(0.045, 0.105);
    const vec2 PACKAGE_MAX = vec2(0.955, 0.895);
    const vec2 CONTENT_MIN = vec2(0.08, 0.15);
    const vec2 CONTENT_MAX = vec2(0.92, 0.85);
    float insidePackage =
      step(PACKAGE_MIN.x, worldPos.x) * step(worldPos.x, PACKAGE_MAX.x)
      * step(PACKAGE_MIN.y, worldPos.y) * step(worldPos.y, PACKAGE_MAX.y);
    float insideContent =
      step(CONTENT_MIN.x, worldPos.x) * step(worldPos.x, CONTENT_MAX.x)
      * step(CONTENT_MIN.y, worldPos.y) * step(worldPos.y, CONTENT_MAX.y);
    float packageScale = u_resolution.y * u_zoom;
    vec2 packageEdgePx = min(worldPos - PACKAGE_MIN, PACKAGE_MAX - worldPos) * packageScale;
    vec2 contentEdgePx = min(worldPos - CONTENT_MIN, CONTENT_MAX - worldPos) * packageScale;
    float packageRim = (1.0 - smoothstep(1.0, 2.5, min(packageEdgePx.x, packageEdgePx.y))) * insidePackage;
    float contentRim = (1.0 - smoothstep(0.8, 2.0, min(contentEdgePx.x, contentEdgePx.y))) * insideContent;
    float bezel = insidePackage * (1.0 - insideContent);
    color = mix(color, vec3(0.035, 0.044, 0.067), insidePackage * 0.68);
    color = mix(color, vec3(0.064, 0.078, 0.108), bezel * 0.92);
    color += vec3(0.20, 0.34, 0.47) * packageRim * 0.62;
    color += vec3(0.12, 0.19, 0.28) * contentRim * 0.62;

    float traceWidth = 1.0 / max(packageScale, 1.0);
    float traceMask =
      trace(worldPos, vec2(0.075, 0.13), vec2(0.925, 0.13), traceWidth) +
      trace(worldPos, vec2(0.075, 0.87), vec2(0.925, 0.87), traceWidth) +
      trace(worldPos, vec2(0.065, 0.13), vec2(0.065, 0.87), traceWidth) +
      trace(worldPos, vec2(0.935, 0.13), vec2(0.935, 0.87), traceWidth);
    float diePixelSpan = min(PACKAGE_MAX.x - PACKAGE_MIN.x, PACKAGE_MAX.y - PACKAGE_MIN.y) * packageScale;
    float traceLod = smoothstep(700.0, 1300.0, diePixelSpan);
    float routePulse = 0.5;
    color += vec3(0.10, 0.39, 0.50) * traceMask * (0.25 + 0.13 * routePulse) * traceLod;
    float etchedMarkings =
      trace(worldPos, vec2(0.34, 0.122), vec2(0.39, 0.122), traceWidth * 0.45) +
      trace(worldPos, vec2(0.41, 0.122), vec2(0.42, 0.122), traceWidth * 0.35) +
      trace(worldPos, vec2(0.44, 0.122), vec2(0.50, 0.122), traceWidth * 0.45) +
      trace(worldPos, vec2(0.52, 0.122), vec2(0.53, 0.122), traceWidth * 0.35) +
      trace(worldPos, vec2(0.55, 0.122), vec2(0.61, 0.122), traceWidth * 0.45);
    color -= vec3(0.008, 0.018, 0.028) * etchedMarkings * 0.8;

    float busRoute =
      trace(worldPos, vec2(0.08, 0.36), vec2(0.92, 0.36), traceWidth * 0.75) +
      trace(worldPos, vec2(0.08, 0.64), vec2(0.92, 0.64), traceWidth * 0.75) +
      trace(worldPos, vec2(0.28, 0.16), vec2(0.28, 0.84), traceWidth * 0.7) +
      trace(worldPos, vec2(0.72, 0.16), vec2(0.72, 0.84), traceWidth * 0.7);
    float busPosition = fract(worldPos.x * 1.7 + worldPos.y * 0.9);
    float busSignal = exp(-abs(busPosition - 0.5) * 46.0);
    color += vec3(0.12, 0.55, 0.72) * busRoute * (0.12 + 0.48 * busSignal) * traceLod;
  }

  color += vec3(0.110, 0.095, 0.190) * majorGrid * minorGrid * 0.095;

  if (u_discharge_age >= 0.0 && u_discharge_age < 1.2) {
    float radius = 1.2 * (1.0 - u_discharge_age / 1.2);
    float ring = exp(-abs(length(centerOffset) - radius) * 48.0);
    color += vec3(0.12, 0.72, 1.0) * ring * (1.0 - u_discharge_age / 1.2);
  }

  float vignette = smoothstep(1.15, 0.25, length(centerOffset));
  color *= mix(0.62, 1.0, vignette);
  out_color = vec4(color, 1.0);
}
`;

const NODE_VERTEX_SHADER_SOURCE = `#version 300 es
precision highp float;

layout(location = 0) in vec3 a_box_vertex;
layout(location = 1) in vec4 a_rect;
layout(location = 2) in vec4 a_meta;
layout(location = 3) in vec3 a_box_normal;
layout(location = 4) in float a_node_height;

uniform vec2 u_resolution;
uniform float u_zoom;
uniform float u_inset_px;
uniform float u_pitch;
uniform float u_yaw;
uniform float u_extrusion;
uniform float u_is_3d;
uniform float u_shadow_pass;
uniform mat4 u_view_projection;

out vec2 v_uv;
out vec2 v_world_pos;
out vec2 v_px_size;
out vec3 v_normal;
flat out vec4 v_meta;
flat out float v_top_face;
out float v_discharge;
uniform float u_discharge_age;

void main() {
  float junk = mod(a_meta.z, 2.0);
  float discharge_progress = clamp(u_discharge_age / 0.6, 0.0, 1.0);
  float contraction = mix(1.0, 0.18, smoothstep(0.0, 1.0, discharge_progress) * junk);
  float is_large_file_glow = mod(floor(a_meta.z / 512.0), 2.0);
  vec2 rect_size = a_rect.zw * contraction;
  float inset_world = min(
    u_inset_px / max(u_resolution.y * u_zoom, 1.0),
    min(rect_size.x, rect_size.y) * 0.18
  );
  rect_size = max(rect_size - vec2(2.0 * inset_world), vec2(0.000001));
  vec2 rect_origin = a_rect.xy + (a_rect.zw * contraction - rect_size) * 0.5;
  float shadow_padding_px = mix(4.0, 14.0, is_large_file_glow);
  float shadow_world = shadow_padding_px / max(u_resolution.y * u_zoom, 1.0);
  vec2 shadow_size = rect_size + vec2(2.0 * shadow_world);
  vec2 world_pos = mix(rect_origin, rect_origin - vec2(shadow_world), u_shadow_pass)
    + a_box_vertex.xy * mix(rect_size, shadow_size, u_shadow_pass);
  float z_base = min(max(a_meta.x - 1.0, 0.0) * 0.003, 0.015) * u_extrusion;
  float z = z_base + a_box_vertex.z * a_node_height * u_extrusion * (1.0 - u_shadow_pass);
  gl_Position = u_view_projection * vec4(world_pos, z, 1.0);
  v_uv = a_box_vertex.xy;
  v_world_pos = world_pos;
  v_px_size = rect_size * vec2(u_resolution.y) * u_zoom;
  vec3 normal = vec3(a_box_normal.x, -a_box_normal.y, a_box_normal.z);
  float cos_yaw = cos(u_yaw);
  float sin_yaw = sin(u_yaw);
  vec2 yaw_normal = vec2(
    normal.x * cos_yaw - normal.y * sin_yaw,
    normal.x * sin_yaw + normal.y * cos_yaw
  );
  float cos_pitch = cos(u_pitch);
  float sin_pitch = sin(u_pitch);
  v_normal = normalize(vec3(
    yaw_normal.x,
    yaw_normal.y * cos_pitch + normal.z * sin_pitch,
    -yaw_normal.y * sin_pitch + normal.z * cos_pitch
  ));
  v_meta = a_meta;
  v_top_face = step(0.5, a_box_normal.z);
  v_discharge = junk * smoothstep(0.0, 1.0, discharge_progress);
}
`;

const NODE_FRAGMENT_SHADER_SOURCE = `#version 300 es
precision highp float;

in vec2 v_uv;
in vec2 v_world_pos;
in vec2 v_px_size;
in vec3 v_normal;
flat in vec4 v_meta;
flat in float v_top_face;
in float v_discharge;

uniform float u_time;
uniform float u_discharge_age;
uniform float u_highlight_junk;
uniform float u_junk_pulse;
uniform float u_is_3d;
uniform float u_shadow_pass;
uniform float u_container_roof_pass;

out vec4 out_color;

void main() {
  if (u_shadow_pass > 0.5) {
    float is_large_file_glow = mod(floor(v_meta.z / 512.0), 2.0);
    float glow_padding_px = 10.0 * is_large_file_glow;
    float shadow_padding_px = mix(4.0, 14.0, is_large_file_glow);
    vec2 pass_px_size = v_px_size + vec2(2.0 * shadow_padding_px);
    vec2 pass_edge_px = min(v_uv, vec2(1.0) - v_uv) * pass_px_size;
    float shadow_edge_px = min(pass_edge_px.x, pass_edge_px.y);
    float shadow_alpha = smoothstep(0.0, 4.0, shadow_edge_px)
      * 0.19 * u_is_3d * (1.0 - is_large_file_glow);
    float shine_sweep = 0.78 + 0.44 * (0.5 + 0.5 * sin(
      (v_uv.x + v_uv.y * 0.42) * 10.0 - u_time * 1.8
    ));
    float glow_alpha = exp(-pow((glow_padding_px - shadow_edge_px) / 7.0, 2.0))
      * 0.16 * is_large_file_glow * shine_sweep;
    float pass_alpha = max(shadow_alpha, glow_alpha);
    vec3 pass_color = mix(
      vec3(0.004, 0.009, 0.016),
      vec3(1.0, 0.72, 0.20),
      glow_alpha / max(pass_alpha, 0.001)
    );
    out_color = vec4(pass_color, pass_alpha);
    return;
  }

  float is_large_file_glow = mod(floor(v_meta.z / 512.0), 2.0);
  float is_container = step(0.5, mod(floor(v_meta.z / 64.0), 2.0));
  float is_top_face = v_top_face;
  if (u_container_roof_pass > 0.5) {
    if (is_container < 0.5 || is_top_face < 0.5) {
      discard;
    }
  } else if (is_container > 0.5 && is_top_face > 0.5) {
    discard;
  }

  float size_px = max(v_px_size.x, v_px_size.y);
  float meso_lod = smoothstep(64.0, 112.0, size_px);
  float micro_lod = smoothstep(208.0, 272.0, size_px);
  float is_aggregate = step(0.5, mod(floor(v_meta.z / 16.0), 2.0));
  float is_win32_protected = step(0.5, mod(floor(v_meta.z / 128.0), 2.0));
  float is_win32_protected_surface = is_win32_protected;
  float is_lock_target = step(0.5, mod(floor(v_meta.z / 256.0), 2.0)) * (1.0 - is_aggregate);
  float is_critical_package = step(0.5, mod(floor(v_meta.z / 1024.0), 2.0));

  // Canonical category palette in src/types/ipc.ts (System #3b82f6, Applications
  // #06b6d4, User Data #8855f7, Media #ffb314). CATEGORY_GAIN is the single knob for
  // die brightness: 1.0 matches the legacy build, lower dims the blocks.
  const float CATEGORY_GAIN = 0.78;
  // Pulls block saturation toward its own luminance; 1.0 keeps the raw palette.
  const float CATEGORY_SATURATION = 0.52;
  vec3 category_color = vec3(0.533, 0.333, 0.969);
  if (v_meta.y < 0.5) {
    category_color = vec3(0.231, 0.510, 0.965);
  } else if (v_meta.y < 1.5) {
    category_color = vec3(0.024, 0.714, 0.831);
  } else if (v_meta.y > 2.5) {
    category_color = vec3(1.0, 0.702, 0.078);
  }
  // Compensate for CATEGORY_GAIN so the protected base tint lands on exact #282828,
  // then keep the shared gain/saturation pipeline and downstream die lighting intact.
  vec3 win32_protected_tint = vec3(40.0 / 255.0) / CATEGORY_GAIN;
  category_color = mix(category_color, win32_protected_tint, is_win32_protected_surface);
  category_color *= CATEGORY_GAIN;
  float block_luma = dot(category_color, vec3(0.2126, 0.7152, 0.0722));
  category_color = mix(vec3(block_luma), category_color, CATEGORY_SATURATION);

  vec3 light_direction = normalize(vec3(-0.42, 0.34, 0.84));
  float diffuse = max(dot(normalize(v_normal), light_direction), 0.0);
  float roof = smoothstep(0.56, 0.88, v_normal.z);
  vec3 side_color = category_color * (0.28 + 0.42 * diffuse);
  vec3 roof_color = category_color * (0.72 + 0.28 * diffuse);
  vec3 color = mix(side_color, roof_color, roof);
  vec2 cell_edge_px = min(v_uv, vec2(1.0) - v_uv) * v_px_size;
  float edge_px = min(cell_edge_px.x, cell_edge_px.y);
  float border = 1.0 - smoothstep(0.35, 1.35, edge_px);
  vec2 frontEdgePx = v_uv * v_px_size;
  vec2 backEdgePx = (1.0 - v_uv) * v_px_size;
  float specularBevel = 1.0 - smoothstep(0.35, 1.35, min(frontEdgePx.x, frontEdgePx.y));
  float shadowBevel = 1.0 - smoothstep(0.35, 1.35, min(backEdgePx.x, backEdgePx.y));
  float elevation = 0.94 + 0.12 * (1.0 - v_uv.y);
  vec3 macro_color = roof_color * 0.92;
  vec3 meso_color = roof_color * elevation;
  vec3 micro_color = roof_color * (1.08 + 0.08 * (1.0 - v_uv.y));
  color = mix(color, mix(macro_color, meso_color, meso_lod), roof);
  color = mix(color, micro_color, micro_lod * roof);
  color += vec3(0.11, 0.36, 0.49) * border * 0.42;
  color += vec3(0.52, 0.76, 0.92) * specularBevel * roof * 0.42;
  float large_glow_rim = 1.0 - smoothstep(1.2, 4.4, edge_px);
  float large_glow_shine = 0.72 + 0.28 * (0.5 + 0.5 * sin(
    (v_uv.x + v_uv.y * 0.42) * 10.0 - u_time * 1.8
  ));
  color += vec3(1.0, 0.76, 0.34) * large_glow_rim * is_large_file_glow
    * roof * large_glow_shine * 0.42;
  color -= vec3(0.025, 0.04, 0.055) * shadowBevel * (0.65 + 0.2 * u_is_3d);
  float container_roof = is_container * is_top_face;
  float container_border = border * container_roof;
  color = mix(color, category_color * 0.62, container_roof * (1.0 - border) * 0.45);
  color = mix(color, category_color * 1.12 + vec3(0.055), container_border * 0.78);
  vec2 cacheCellPx = mod(v_uv * v_px_size, 36.0);
  vec2 cacheEdgePx = min(cacheCellPx, 36.0 - cacheCellPx);
  float cacheLines = 1.0 - smoothstep(0.55, 1.4, min(cacheEdgePx.x, cacheEdgePx.y));
  float cacheLod = smoothstep(96.0, 220.0, min(v_px_size.x, v_px_size.y));
  color = mix(color, color * 0.76, cacheLines * cacheLod * roof * 0.16);
  vec2 routeCellPx = mod(v_uv * v_px_size, 72.0);
  float horizontalRoute =
    (1.0 - smoothstep(0.5, 1.4, abs(routeCellPx.y - 18.0)))
    * smoothstep(8.0, 14.0, routeCellPx.x)
    * (1.0 - smoothstep(56.0, 62.0, routeCellPx.x));
  float verticalRoute =
    (1.0 - smoothstep(0.5, 1.4, abs(routeCellPx.x - 54.0)))
    * smoothstep(20.0, 26.0, routeCellPx.y)
    * (1.0 - smoothstep(52.0, 58.0, routeCellPx.y));
  float routeVia = exp(-length(routeCellPx - vec2(54.0, 18.0)) * 0.45);
  color += vec3(0.10, 0.38, 0.50)
    * clamp(horizontalRoute + verticalRoute, 0.0, 1.0) * cacheLod * 0.2;
  color += vec3(0.19, 0.57, 0.69) * routeVia * cacheLod * 0.12;
  const vec2 LOCK_SCAN_NORMAL = vec2(0.72, 0.69);
  vec2 lock_scan_px = (v_uv - vec2(0.5)) * v_px_size;
  float lock_stripe_position = mod(
    dot(lock_scan_px, LOCK_SCAN_NORMAL) - u_time * 36.0,
    92.0
  );
  float lock_stripe_aa = max(fwidth(lock_stripe_position), 1.0);
  float lock_yellow_stripe =
    1.0 - smoothstep(46.0 - lock_stripe_aa, 46.0 + lock_stripe_aa, lock_stripe_position);
  vec3 lock_stripe_color = mix(vec3(0.008), vec3(1.0, 0.96, 0.0), lock_yellow_stripe);
  float critical_stripe_position = mod(
    dot(lock_scan_px, LOCK_SCAN_NORMAL) - u_time * 36.0,
    140.0
  );
  float critical_stripe_aa = max(fwidth(critical_stripe_position), 1.0);
  float critical_white_stripe =
    1.0 - smoothstep(24.0 - critical_stripe_aa, 24.0 + critical_stripe_aa, critical_stripe_position);
  vec3 critical_shield_color = mix(
    vec3(0.015),
    vec3(1.0),
    critical_white_stripe
  );
  color = mix(color, critical_shield_color, is_critical_package * roof * 0.24);
  vec2 array_cells = fract(v_uv * max(v_px_size / 10.0, vec2(1.0)));
  float array_edges = step(array_cells.x, 0.035) + step(array_cells.y, 0.035);
  color = mix(color, color * 0.68, clamp(array_edges, 0.0, 1.0) * is_aggregate * 0.24);

  float is_junk = step(0.5, mod(v_meta.z, 2.0));
  float is_selected = step(0.5, mod(floor(v_meta.z / 8.0), 2.0));
  color = mix(color, vec3(0.82, 0.20, 0.07), is_junk * u_highlight_junk * 0.24);
  color += vec3(1.0, 0.31, 0.04) * is_junk * u_junk_pulse * border * u_highlight_junk * 0.8;
  color += vec3(1.0, 0.56, 0.18) * is_junk * u_junk_pulse * border * u_highlight_junk * 0.45;
  color += vec3(0.28, 0.86, 1.0) * is_selected * border * 1.4;
  color = mix(color, vec3(0.018, 0.032, 0.052), v_discharge * 0.86);

  if (u_discharge_age >= 0.0 && u_discharge_age < 1.2) {
    float radius = 0.78 * (1.0 - u_discharge_age / 1.2);
    float ring = exp(-abs(length(v_world_pos - vec2(0.5)) - radius) * 90.0);
    color += vec3(0.12, 0.72, 1.0) * ring * (1.0 - u_discharge_age / 1.2);
  }

  float is_context_dimmed = step(0.5, mod(floor(v_meta.z / 32.0), 2.0));
  float alpha = mix(1.0, 0.18, container_roof);
  alpha = mix(alpha, 0.92, container_border);
  float luminance = dot(color, vec3(0.24, 0.62, 0.14));
  color = mix(color, vec3(luminance * 0.78), is_context_dimmed * 0.68);
  alpha = mix(alpha, 0.28, is_context_dimmed);
  float protected_luminance = dot(color, vec3(0.2126, 0.7152, 0.0722));
  color = mix(color, vec3(protected_luminance), is_win32_protected_surface);
  color = mix(color, lock_stripe_color, is_lock_target * roof * 0.32);
  // Keep the decal legible on broad roofs and at steep camera angles without letting it
  // grow beyond a compact surface badge on small protected cells.
  float lock_pixel_size = clamp(min(v_px_size.x, v_px_size.y) * 0.14, 30.0, 72.0);
  vec2 lock_p = (v_uv - vec2(0.5)) * v_px_size / lock_pixel_size;
  vec2 body_q = abs(vec2(lock_p.x, lock_p.y - 0.22)) - vec2(0.31, 0.25);
  float body_distance = length(max(body_q, 0.0)) + min(max(body_q.x, body_q.y), 0.0) - 0.065;
  float aa = max(fwidth(body_distance), 0.012);
  float body = 1.0 - smoothstep(-aa, aa, body_distance);
  float shackle_distance = abs(length(lock_p - vec2(0.0, -0.015)) - 0.22) - 0.065;
  float shackle = (1.0 - smoothstep(-aa, aa, shackle_distance)) * step(lock_p.y, 0.035);
  float silhouette = max(body, shackle) * is_lock_target * v_top_face;
  color = mix(color, vec3(0.76, 0.80, 0.84), silhouette);
  out_color = vec4(color, alpha);
}
`;

const INSTANCE_STRIDE_BYTES = 32;
// The backend lays the whole visible die out in one world unit, so the overview
// frames that square directly and leaves a small margin around it.
const TREEMAP_WORLD_WIDTH = 1;
const TREEMAP_WORLD_HEIGHT = 1;
const OVERVIEW_FIT_FRACTION = 0.86;
// Hardware blueprint design space. One world unit maps to a fixed number of design
// pixels, and world (0, 0) lands on the treemap origin inside the storage chip.
const STORAGE_SSD_DESIGN_SCALE = 180;
const STORAGE_SSD_DESIGN_ORIGIN_X = 488;
const STORAGE_SSD_DESIGN_ORIGIN_Y = 70;
const STORAGE_USB_DESIGN_SCALE = 248;
const STORAGE_USB_DESIGN_ORIGIN_X = 471;
const STORAGE_USB_DESIGN_ORIGIN_Y = 46;
const STORAGE_HDD_DESIGN_SCALE = 248;
const STORAGE_HDD_DESIGN_ORIGIN_X = 104;
const STORAGE_HDD_DESIGN_ORIGIN_Y = 232;
// Fallback USB treemap bounds in design space (minX, minY, maxX, maxY) used until
// the first visible node buffer arrives and the live bounds replace them.
const USB_TREEMAP_BOUNDS_DEFAULT: readonly [number, number, number, number] = [
  501.5, 75.0, 706.6, 257.5,
];
// Stencil slots per chip label line; the shader keeps a matching 12 entry array.
const USB_CHIP_LABEL_SLOTS = 12;
// Glyph ids shared with the background shader dot-matrix table.
const USB_CHIP_GLYPHS: Readonly<Record<string, number>> = {
  U: 1,
  S: 2,
  B: 3,
  "-": 4,
  "0": 5,
  "1": 6,
  "2": 7,
  "3": 8,
  "4": 9,
  "5": 10,
  "6": 11,
  "7": 12,
  "8": 13,
  "9": 14,
  A: 15,
  M: 16,
};

/** Encodes one chip label line into stencil slot ids and returns its length. */
function encodeUsbChipLabel(text: string, slots: Int32Array): number {
  const length = Math.min(text.length, slots.length);
  slots.fill(0);
  for (let index = 0; index < length; index += 1) {
    slots[index] = USB_CHIP_GLYPHS[text[index]] ?? 0;
  }
  return length;
}

/** Returns the two digit ISO year plus two digit ISO week stamp, e.g. "2649A". */
function usbChipWeekStamp(now: Date): string {
  const thursday = new Date(Date.UTC(now.getFullYear(), now.getMonth(), now.getDate()));
  const weekday = thursday.getUTCDay() || 7;
  thursday.setUTCDate(thursday.getUTCDate() + 4 - weekday);
  const isoYear = thursday.getUTCFullYear();
  const week = Math.ceil(
    ((thursday.getTime() - Date.UTC(isoYear, 0, 1)) / 86_400_000 + 1) / 7
  );
  return String(isoYear % 100).padStart(2, "0") + String(week).padStart(2, "0") + "A";
}

// The drive plate is drawn above the die, so the overview fit reserves a strip
// for it instead of letting it collide with the floating HUD.
const DRIVE_LABEL_RESERVE_CSS = 56;
const DRIVE_LABEL_GAP_CSS = 12;
const DRIVE_LABEL_LINE_CSS = 19;

interface StorageBoardFrame {
  centerX: number;
  topY: number;
  worldWidth: number;
  worldHeight: number;
}

function storageBoardFrame(storageStyle: number): StorageBoardFrame {
  const isUsb = storageStyle === 2;
  const isHdd = storageStyle === 3;
  const scale = isUsb
    ? STORAGE_USB_DESIGN_SCALE
    : isHdd
      ? STORAGE_HDD_DESIGN_SCALE
      : STORAGE_SSD_DESIGN_SCALE;
  const originX = isUsb
    ? STORAGE_USB_DESIGN_ORIGIN_X
    : isHdd
      ? STORAGE_HDD_DESIGN_ORIGIN_X
      : STORAGE_SSD_DESIGN_ORIGIN_X;
  const originY = isUsb
    ? STORAGE_USB_DESIGN_ORIGIN_Y
    : isHdd
      ? STORAGE_HDD_DESIGN_ORIGIN_Y
      : STORAGE_SSD_DESIGN_ORIGIN_Y;
  const designHeight = isUsb ? 340 : isHdd ? 660 : 320;
  return {
    centerX: (500 - originX) / scale,
    topY: -originY / scale,
    worldWidth: 1000 / scale,
    worldHeight: designHeight / scale,
  };
}
const HIERARCHY_Z_STEP = 0.004;
const MAX_HIERARCHY_BASE = 0.02;
const MAX_EXTRUSION_HEIGHT = 0.17;
const GPU_FLAG_CONTEXT_DIMMED = 32;

function isWithinFocus(path: string, focusPath: string | null): boolean {
  if (!focusPath) {
    return true;
  }
  const focus = focusPath.replace(/\\+$/, "").toLowerCase();
  const candidate = path.replace(/\\+$/, "").toLowerCase();
  return candidate === focus || candidate.startsWith(`${focus}\\`);
}

function createBoxGeometry(): Float32Array {
  const vertices: number[] = [];
  const addFace = (
    normal: readonly [number, number, number],
    corners: readonly [
      readonly [number, number, number],
      readonly [number, number, number],
      readonly [number, number, number],
      readonly [number, number, number]
    ]
  ): void => {
    for (const index of [0, 1, 2, 0, 2, 3]) {
      vertices.push(...corners[index], ...normal);
    }
  };

  addFace([0, 0, 1], [[0, 0, 1], [1, 0, 1], [1, 1, 1], [0, 1, 1]]);
  addFace([0, -1, 0], [[0, 0, 0], [1, 0, 0], [1, 0, 1], [0, 0, 1]]);
  addFace([0, 1, 0], [[0, 1, 0], [0, 1, 1], [1, 1, 1], [1, 1, 0]]);
  addFace([-1, 0, 0], [[0, 0, 0], [0, 0, 1], [0, 1, 1], [0, 1, 0]]);
  addFace([1, 0, 0], [[1, 0, 0], [1, 1, 0], [1, 1, 1], [1, 0, 1]]);
  addFace([0, 0, -1], [[0, 1, 0], [1, 1, 0], [1, 0, 0], [0, 0, 0]]);
  return new Float32Array(vertices);
}

const BOX_GEOMETRY = createBoxGeometry();

function extrusionHeight(sizeBytes: number): number {
  const gigabytes = Math.max(0, sizeBytes) / 1024 ** 3;
  return Math.min(MAX_EXTRUSION_HEIGHT, 0.02 + Math.log2(1 + gigabytes) * 0.035);
}

function hierarchyBase(depth: number): number {
  return Math.min(Math.max(0, depth - 1) * HIERARCHY_Z_STEP, MAX_HIERARCHY_BASE);
}

function updateViewProjection(
  matrix: Float32Array,
  cameraX: number,
  cameraY: number,
  zoom: number,
  aspectRatio: number,
  pitch: number,
  yaw: number
): void {
  const cosYaw = Math.cos(yaw);
  const sinYaw = Math.sin(yaw);
  const cosPitch = Math.cos(pitch);
  const sinPitch = Math.sin(pitch);
  const scaleX = (2 * zoom) / Math.max(aspectRatio, 0.0001);
  const scaleY = 2 * zoom;
  const depthScale = 0.18;
  const rotatedCenterY = -sinYaw * cameraX + cosYaw * cameraY;
  matrix[0] = scaleX * cosYaw;
  matrix[1] = scaleY * cosPitch * sinYaw;
  matrix[2] = depthScale * sinPitch * sinYaw;
  matrix[3] = 0;
  matrix[4] = scaleX * sinYaw;
  matrix[5] = -scaleY * cosPitch * cosYaw;
  matrix[6] = -depthScale * sinPitch * cosYaw;
  matrix[7] = 0;
  matrix[8] = 0;
  matrix[9] = scaleY * sinPitch;
  matrix[10] = -depthScale * cosPitch;
  matrix[11] = 0;
  matrix[12] = -scaleX * (cosYaw * cameraX + sinYaw * cameraY);
  matrix[13] = scaleY * cosPitch * rotatedCenterY;
  matrix[14] = depthScale * sinPitch * rotatedCenterY;
  matrix[15] = 1;
}

function projectPoint(
  matrix: Float32Array,
  x: number,
  y: number,
  z: number,
  width: number,
  height: number
): { x: number; y: number; depth: number } {
  const clipX = matrix[0] * x + matrix[4] * y + matrix[8] * z + matrix[12];
  const clipY = matrix[1] * x + matrix[5] * y + matrix[9] * z + matrix[13];
  const clipZ = matrix[2] * x + matrix[6] * y + matrix[10] * z + matrix[14];
  const clipW = matrix[3] * x + matrix[7] * y + matrix[11] * z + matrix[15];
  const reciprocalW = 1 / Math.max(Math.abs(clipW), 0.0001);
  return {
    x: (clipX * reciprocalW * 0.5 + 0.5) * width,
    y: (0.5 - clipY * reciprocalW * 0.5) * height,
    depth: clipZ * reciprocalW,
  };
}

function pointInPolygon(
  x: number,
  y: number,
  polygon: ReadonlyArray<{ x: number; y: number }>
): boolean {
  let inside = false;
  for (let index = 0, previous = polygon.length - 1; index < polygon.length; previous = index, index += 1) {
    const currentPoint = polygon[index];
    const previousPoint = polygon[previous];
    const crosses =
      currentPoint.y > y !== previousPoint.y > y &&
      x <
        ((previousPoint.x - currentPoint.x) * (y - currentPoint.y)) /
          (previousPoint.y - currentPoint.y) +
          currentPoint.x;
    if (crosses) {
      inside = !inside;
    }
  }
  return inside;
}

function formatLabelBytes(bytes: number): string {
  if (bytes >= 1024 ** 3) {
    return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
  }
  if (bytes >= 1024 ** 2) {
    return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${bytes} B`;
}

function compileShader(
  gl: WebGL2RenderingContext,
  type: number,
  source: string
): WebGLShader {
  const shader = gl.createShader(type);
  if (!shader) {
    throw new Error("Failed to allocate WebGL2 shader object.");
  }
  gl.shaderSource(shader, source);
  gl.compileShader(shader);
  if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
    const info = gl.getShaderInfoLog(shader) ?? "Unknown shader compile error";
    gl.deleteShader(shader);
    throw new Error(`WebGL2 shader compilation failed: ${info}`);
  }
  return shader;
}

function createProgram(
  gl: WebGL2RenderingContext,
  vertexSource: string,
  fragmentSource: string
): WebGLProgram {
  const vertexShader = compileShader(gl, gl.VERTEX_SHADER, vertexSource);
  const fragmentShader = compileShader(gl, gl.FRAGMENT_SHADER, fragmentSource);
  const program = gl.createProgram();
  if (!program) {
    gl.deleteShader(vertexShader);
    gl.deleteShader(fragmentShader);
    throw new Error("Failed to allocate WebGL2 shader program.");
  }

  gl.attachShader(program, vertexShader);
  gl.attachShader(program, fragmentShader);
  gl.linkProgram(program);
  gl.deleteShader(vertexShader);
  gl.deleteShader(fragmentShader);

  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
    const info = gl.getProgramInfoLog(program) ?? "Unknown program link error";
    gl.deleteProgram(program);
    throw new Error(`WebGL2 program linking failed: ${info}`);
  }
  return program;
}

export interface SiliconRendererOptions {
  canvas: HTMLCanvasElement;
  labelCanvas: HTMLCanvasElement;
  onStatusChange: (text: string, healthy: boolean) => void;
  onNodeHover: (node: GpuNodeRect | null, clientX: number, clientY: number) => void;
  /** `clientX`/`clientY` are negative when the selection is programmatic (e.g. search focus). */
  onNodeSelect: (node: GpuNodeRect | null, clientX: number, clientY: number) => void;
  onNodeContextMenu: (node: GpuNodeRect | null, clientX: number, clientY: number) => void;
  onPathChange: (path: string, depth: number) => void;
  onLoadStateChange: (message: string | null) => void;
  onViewModeChange: (mode: "2d" | "3d") => void;
  onOrbitHintChange: (active: boolean) => void;
  onZoomStateChange: (zoomedIntoDie: boolean) => void;
}

export interface GpuNodeRect {
  nodeIndex: number;
  parentNodeIndex: number;
  x: number;
  y: number;
  w: number;
  h: number;
  name: string;
  sizeBytes: number;
  path: string;
  category: string;
  largeMediaGlow: boolean;
  criticalPackage: boolean;
  packageFile: boolean;
  junk: boolean;
  reclaimable: boolean;
      isAggregate: boolean;
  isDirectory: boolean;
  diffKind: number;
  deltaBytes: number;
  win32Protected: boolean;
  win32ProtectedFolder: boolean;
}

export class SiliconGridRenderer {
  private readonly canvas: HTMLCanvasElement;
  private readonly labelCanvas: HTMLCanvasElement;
  private readonly labelContext: CanvasRenderingContext2D;
  private readonly onStatusChange: (text: string, healthy: boolean) => void;
  private readonly onNodeHover: SiliconRendererOptions["onNodeHover"];
  private readonly onNodeSelect: SiliconRendererOptions["onNodeSelect"];
  private readonly onNodeContextMenu: SiliconRendererOptions["onNodeContextMenu"];
  private readonly onPathChange: SiliconRendererOptions["onPathChange"];
  private readonly onLoadStateChange: SiliconRendererOptions["onLoadStateChange"];
  private readonly onViewModeChange: SiliconRendererOptions["onViewModeChange"];
  private readonly onOrbitHintChange: SiliconRendererOptions["onOrbitHintChange"];
  private readonly onZoomStateChange: SiliconRendererOptions["onZoomStateChange"];
  private zoomedIntoDie = false;
  private gl: WebGL2RenderingContext | null = null;
  private backgroundProgram: WebGLProgram | null = null;
  private nodeProgram: WebGLProgram | null = null;
  private backgroundVao: WebGLVertexArrayObject | null = null;
  private nodeVao: WebGLVertexArrayObject | null = null;
  private boxGeometryBuffer: WebGLBuffer | null = null;
  private instanceBuffer: WebGLBuffer | null = null;
  private nodeHeightBuffer: WebGLBuffer | null = null;
  private backgroundResolutionLoc: WebGLUniformLocation | null = null;
  private backgroundCameraLoc: WebGLUniformLocation | null = null;
  private backgroundAspectLoc: WebGLUniformLocation | null = null;
  private backgroundTimeLoc: WebGLUniformLocation | null = null;
  private backgroundDischargeLoc: WebGLUniformLocation | null = null;
  private backgroundZoomLoc: WebGLUniformLocation | null = null;
  private backgroundStorageStyleLoc: WebGLUniformLocation | null = null;
  private backgroundStorageBoardLoc: WebGLUniformLocation | null = null;
  private backgroundUsbTreemapBoundsLoc: WebGLUniformLocation | null = null;
  private backgroundUsbLabelChars0Loc: WebGLUniformLocation | null = null;
  private backgroundUsbLabelChars1Loc: WebGLUniformLocation | null = null;
  private backgroundUsbLabelLengthsLoc: WebGLUniformLocation | null = null;
  private backgroundPitchLoc: WebGLUniformLocation | null = null;
  private backgroundYawLoc: WebGLUniformLocation | null = null;
  private nodeResolutionLoc: WebGLUniformLocation | null = null;
  private nodeZoomLoc: WebGLUniformLocation | null = null;
  private nodePitchLoc: WebGLUniformLocation | null = null;
  private nodeYawLoc: WebGLUniformLocation | null = null;
  private nodeExtrusionLoc: WebGLUniformLocation | null = null;
  private nodeIs3dLoc: WebGLUniformLocation | null = null;
  private nodeShadowPassLoc: WebGLUniformLocation | null = null;
  private nodeContainerRoofPassLoc: WebGLUniformLocation | null = null;
  private nodeViewProjectionLoc: WebGLUniformLocation | null = null;
  private nodeTimeLoc: WebGLUniformLocation | null = null;
  private nodeDischargeLoc: WebGLUniformLocation | null = null;
  private nodeHighlightJunkLoc: WebGLUniformLocation | null = null;
  private nodeInsetLoc: WebGLUniformLocation | null = null;
  private nodeJunkPulseLoc: WebGLUniformLocation | null = null;
  private readonly frames = new FrameScheduler(window, (nowMs) => this.renderFrame(nowMs));
  private dieVisible = false;
  private junkVisibilityDirty = true;
  private visibleJunk = false;
  private labelsSuppressed = false;
  private sceneTimeSec = 0;
  private wasMoving = false;
  private resizeObserver: ResizeObserver | null = null;
  private viewportTimer: number | null = null;
  private startTimeMs = 0;
  private lastFrameMs = 0;
  private pixelWidth = 0;
  private pixelHeight = 0;
  private instanceCapacityBytes = 8192 * INSTANCE_STRIDE_BYTES;
  private nodeHeightCapacityBytes = 8192 * Float32Array.BYTES_PER_ELEMENT;
  private instanceCount = 0;
  private sourceInstanceData: Float32Array | null = null;
  private usbTreemapBounds: [number, number, number, number] = [
    USB_TREEMAP_BOUNDS_DEFAULT[0],
    USB_TREEMAP_BOUNDS_DEFAULT[1],
    USB_TREEMAP_BOUNDS_DEFAULT[2],
    USB_TREEMAP_BOUNDS_DEFAULT[3],
  ];
  private usbChipLabelChars0 = new Int32Array(USB_CHIP_LABEL_SLOTS);
  private usbChipLabelChars1 = new Int32Array(USB_CHIP_LABEL_SLOTS);
  private usbChipLabelLengths: [number, number] = [0, 0];
  private sourceNodeIndices: number[] | null = null;
  private sourceNodeMetadata: GpuNodeMetadata[] | null = null;
  private instanceData: Float32Array | null = null;
  private instanceHeights: Float32Array | null = null;
  private instanceNodeIndices: number[] = [];
  private instanceNodeMetadata: GpuNodeMetadata[] = [];
  private readonly visibleCategories = new Set([0, 1, 2, 3]);
  private selectedNodeIndex: number | null = null;
  private pendingFocusNodeIndex: number | null = null;
  private nodesDirty = false;
  private contextLost = false;
  private cameraX = 0.5;
  private cameraY = 0.5;
  private targetCameraX = 0.5;
  private targetCameraY = 0.5;
  private zoom = 1.0;
  private targetZoom = 1.0;
  private cameraDirty = false;
  private viewMode: "2d" | "3d" = "2d";
  private cameraPitch = 0;
  private targetCameraPitch = 0;
  private cameraYaw = 0;
  private targetCameraYaw = 0;
  private extrusion = 0;
  private targetExtrusion = 0;
  private transitionStartMs = -1;
  private transitionFromPitch = 0;
  private transitionFromExtrusion = 0;
  private saved2dZoom = 1;
  private viewProjectionMatrix = new Float32Array(16);
  private pointerGesture: {
    pointerId: number;
    button: number;
    mode: "pan" | "orbit" | "context";
    startX: number;
    startY: number;
    x: number;
    y: number;
    lastTimeMs: number;
    movedDistance: number;
  } | null = null;
  private suppressNativeContextUntil = 0;
  private spaceHeld = false;
  private orbitVelocityYaw = 0;
  private orbitVelocityPitch = 0;
  private suppressClickUntilMs = 0;
  private overlayDirty = true;
  private highlightJunk = true;
  private storageStyle = 0;
  private driveTitle = "";
  private driveDetails = "";
  private navigation: Array<{ path: string; rootId: number; rect?: GpuNodeRect }> = [];
  private volumeRootPath = "C:\\";
  private focusPath: string | null = null;
  private overviewZoom = 1;
  private cameraTransition: {
    startMs: number;
    fromX: number;
    fromY: number;
    fromZoom: number;
    toX: number;
    toY: number;
    toZoom: number;
  } | null = null;
  private dischargeStartSec = -1;
  private requestInFlight = false;
  private refreshAfterRequest = false;
  private viewportRevision = 0;
  private gpuErrorActive = false;
  private lastViewportRefreshMs = 0;
  private loadMessage: string | null = null;
  private hasFreshBuffer = false;
  private pendingDischargeBuffer: {
    buffer: ArrayBuffer;
    metadata: GpuNodeMetadataBuffers;
  } | null = null;

  constructor(options: SiliconRendererOptions) {
    this.canvas = options.canvas;
    this.labelCanvas = options.labelCanvas;
    this.setDieVisible(false);
    const labelContext = this.labelCanvas.getContext("2d");
    if (!labelContext) {
      throw new Error("Failed to initialize the on-die text overlay.");
    }
    this.labelContext = labelContext;
    this.onStatusChange = options.onStatusChange;
    this.onNodeHover = options.onNodeHover;
    this.onNodeSelect = options.onNodeSelect;
    this.onNodeContextMenu = options.onNodeContextMenu;
    this.onPathChange = options.onPathChange;
    this.onLoadStateChange = options.onLoadStateChange;
    this.onViewModeChange = options.onViewModeChange;
    this.onOrbitHintChange = options.onOrbitHintChange;
    this.onZoomStateChange = options.onZoomStateChange;
  }

  public start(): void {
    const gl = this.canvas.getContext("webgl2", {
      alpha: false,
      antialias: false,
      depth: true,
      stencil: false,
      powerPreference: "low-power",
      preserveDrawingBuffer: true,
    });

    if (!gl) {
      this.onStatusChange("Error — WebGL2 Unavailable", false);
      throw new Error("WebGL2 context initialization failed.");
    }

    this.gl = gl;
    this.initPipeline(gl);
    this.bindEvents();
    this.syncCanvasSize();
    this.startTimeMs = performance.now();
    this.lastFrameMs = this.startTimeMs;
    this.onStatusChange("Ready — WebGL2 Online", true);
    this.updateFrameVisibility();
  }

  public refreshGpuNodes(discharge = false): void {
    this.selectedNodeIndex = null;
    this.rebuildFilteredInstances();
    this.onNodeSelect(null, 0, 0);
    this.onNodeHover(null, 0, 0);
    if (discharge) {
      this.dischargeStartSec = (performance.now() - this.startTimeMs) * 0.001;
    }
    this.scheduleViewportRefresh();
  }

  /** Queues a node that must be selected and framed as soon as the next buffer arrives. */
  public requestFocusNode(nodeIndex: number): void {
    this.pendingFocusNodeIndex = nodeIndex;
  }

  /** Selects and frames an already loaded node; returns `false` when it is not on the current die. */
  public focusIndexedNode(nodeIndex: number): boolean {
    const node = this.getVisibleNodeRects().find((candidate) => candidate.nodeIndex === nodeIndex);
    if (!node) {
      return false;
    }
    this.selectedNodeIndex = nodeIndex;
    this.rebuildFilteredInstances();
    this.focusCameraOn(node);
    // Negative coordinates flag a programmatic focus so listeners never drill through.
    this.onNodeSelect(node, -1, -1);
    return true;
  }

  public beginLoading(message: string): void {
    this.viewportRevision += 1;
    this.hasFreshBuffer = false;
    this.loadMessage = message;
    this.onLoadStateChange(message);
  }

  public cancelLoading(): void {
    this.loadMessage = null;
    this.hasFreshBuffer = false;
    this.onLoadStateChange(null);
  }

  public setDieVisible(visible: boolean): void {
    this.dieVisible = visible;
    const visibility = visible ? "visible" : "hidden";
    this.canvas.style.visibility = visibility;
    this.labelCanvas.style.visibility = visibility;
    this.updateFrameVisibility();
  }

  public setCategoryVisibility(categoryId: number, visible: boolean): void {
    if (visible) {
      this.visibleCategories.add(categoryId);
    } else {
      this.visibleCategories.delete(categoryId);
    }
    this.rebuildFilteredInstances();
  }

  public setHighlightJunk(enabled: boolean): void {
    if (enabled !== this.highlightJunk) {
      this.highlightJunk = enabled;
      this.junkVisibilityDirty = true;
      this.frames.invalidate();
    }
  }

  public setRootPath(path: string): void {
    this.volumeRootPath = path.endsWith("\\") ? path : `${path}\\`;
    this.returnToOverview();
  }

  public setDriveDisplayInfo(info: DriveDisplayInfo | null): void {
    if (!info) {
      this.driveTitle = "";
      this.driveDetails = "";
      this.storageStyle = 0;
      this.usbChipLabelLengths = [0, 0];
      this.invalidateOverlay();
      return;
    }
    const nextStorageStyle =
      info.drive_type === "SSD"
        ? 1
        : info.drive_type === "USB Flash"
          ? 2
          : info.drive_type === "HDD"
            ? 3
            : 0;
    const storageStyleChanged = nextStorageStyle !== this.storageStyle;
    this.storageStyle = nextStorageStyle;
    this.driveTitle = info.title || info.model_code || info.volume;
    const gibibyte = 1024 ** 3;
    const formatGigabytes = (bytes: number): string =>
      new Intl.NumberFormat("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 }).format(
        bytes / gibibyte
      );
    const usedBytes = Math.max(0, info.total_bytes - info.free_bytes);
    this.driveDetails = `${formatGigabytes(usedBytes)} GB USED / ${formatGigabytes(info.free_bytes)} GB FREE · ${info.file_system}`;
    this.invalidateOverlay();
    if (storageStyleChanged && this.focusPath === null) {
      this.returnToOverview();
    }
    this.updateUsbChipLabel(info.total_bytes, new Date());
  }

  /**
   * Pumps the dynamically stamped QFP package label: total capacity in binary
   * MiB on the first line, ISO year and week code on the second.
   */
  private updateUsbChipLabel(totalBytes: number, now: Date): void {
    const totalMebibytes = Math.max(0, Math.round(totalBytes / (1024 * 1024)));
    const length0 = encodeUsbChipLabel("USB-" + totalMebibytes + "M", this.usbChipLabelChars0);
    const length1 = encodeUsbChipLabel(usbChipWeekStamp(now), this.usbChipLabelChars1);
    this.usbChipLabelLengths = [length0, length1];
  }

  public drillInto(node: GpuNodeRect, path: string): void {
    if (!node.isDirectory || this.focusPath?.toLowerCase() === path.toLowerCase()) {
      return;
    }
    if (this.focusPath === null) {
      this.overviewZoom = this.zoom;
    }
    this.focusPath = path;
    const visibleNodes = this.getVisibleNodeRects();
    const nodesByIndex = new Map(visibleNodes.map((visibleNode) => [visibleNode.nodeIndex, visibleNode]));
    const ancestry = [node];
    let current = node;
    const visited = new Set([node.nodeIndex]);
    while (current.parentNodeIndex !== 5 && !visited.has(current.parentNodeIndex)) {
      const parent = nodesByIndex.get(current.parentNodeIndex);
      if (!parent?.isDirectory) {
        break;
      }
      visited.add(parent.nodeIndex);
      ancestry.push(parent);
      current = parent;
    }
    ancestry.reverse();
    this.navigation = [
      { path: this.volumeRootPath, rootId: 5 },
      ...ancestry.map((directory) => ({
        path: directory.path,
        rootId: directory.nodeIndex,
        rect: directory,
      })),
    ];
    this.rebuildFilteredInstances();
    this.focusCameraOn(node);
    this.onPathChange(path, this.navigation.length - 1);
  }

  public drillIntoContainingFolder(node: GpuNodeRect): void {
    if (node.isDirectory) {
      this.drillInto(node, node.path);
      return;
    }
    if (node.parentNodeIndex === 5) {
      this.returnToOverview();
      return;
    }
    const parent = this.getVisibleNodeRects().find(
      (candidate) => candidate.nodeIndex === node.parentNodeIndex && candidate.isDirectory
    );
    if (parent) {
      this.drillInto(parent, parent.path);
    }
  }

  public navigateToBreadcrumb(index: number): void {
    const entry = this.navigation[index];
    if (!entry) {
      return;
    }
    this.navigation.length = index + 1;
    if (index === 0 || !entry.rect) {
      this.returnToOverview();
      return;
    }
    this.focusPath = entry.path;
    this.rebuildFilteredInstances();
    this.focusCameraOn(entry.rect);
    this.onPathChange(entry.path, index);
  }

  private getVisibleNodeRects(): GpuNodeRect[] {
    const data = this.sourceInstanceData;
    const indices = this.sourceNodeIndices;
    const metadata = this.sourceNodeMetadata;
    if (!data || !indices || !metadata) {
      return [];
    }
    const nodes: GpuNodeRect[] = [];
    for (let offset = 0; offset < data.length; offset += GPU_NODE_FLOATS) {
      const position = offset / GPU_NODE_FLOATS;
      const nodeMetadata = metadata[position];
      const nodeIndex = indices[position];
      if (!nodeMetadata || nodeIndex === undefined) {
        continue;
      }
      nodes.push({
        nodeIndex,
        parentNodeIndex: nodeMetadata.parentNodeIndex,
        x: data[offset],
        y: data[offset + 1],
        w: data[offset + 2],
        h: data[offset + 3],
        name: nodeMetadata.name,
        sizeBytes: nodeMetadata.sizeBytes,
        path: nodeMetadata.path,
        category: nodeMetadata.category,
        largeMediaGlow: Math.floor(data[offset + 6] / 512) % 2 === 1,
        criticalPackage: Math.floor(data[offset + 6] / 1024) % 2 === 1,
        packageFile: Math.floor(data[offset + 6] / 2048) % 2 === 1,
        junk: nodeMetadata.junk,
        reclaimable: nodeMetadata.reclaimable,
        isAggregate: nodeMetadata.isAggregate,
        isDirectory: nodeMetadata.isDirectory,
        diffKind: nodeMetadata.diffKind,
        deltaBytes: nodeMetadata.deltaBytes,
        win32Protected: nodeMetadata.win32Protected,
        win32ProtectedFolder: nodeMetadata.win32ProtectedFolder,
      });
    }
    return nodes;
  }

  private focusCameraOn(node: GpuNodeRect): void {
    const camera = this.getCameraForNode(node);
    this.startCameraTransition(camera.x, camera.y, camera.zoom);
  }

  private getCameraForNode(node: GpuNodeRect): { x: number; y: number; zoom: number } {
    const width = Math.max(1, this.canvas.clientWidth);
    const height = Math.max(1, this.canvas.clientHeight);
    const hudBottom = document.querySelector(".hud-stack")?.getBoundingClientRect().bottom ?? 0;
    const legendTop = document.querySelector(".map-legend")?.getBoundingClientRect().top ?? height;
    const safeTop = Math.max(16, hudBottom + 16);
    const safeBottom = Math.min(height - 16, legendTop - 16);
    const safeHeight = Math.max(1, safeBottom - safeTop);
    const pitch = this.targetCameraPitch;
    const yaw = this.targetCameraYaw;
    const z = (hierarchyBase(this.getDepthForNode(node.nodeIndex)) +
      extrusionHeight(node.sizeBytes)) * this.targetExtrusion;
    const projectedWidth =
      Math.abs(Math.cos(yaw)) * node.w + Math.abs(Math.sin(yaw)) * node.h;
    const projectedHeight =
      (Math.abs(Math.sin(yaw)) * node.w + Math.abs(Math.cos(yaw)) * node.h) *
        Math.cos(pitch) +
      z * Math.sin(pitch);
    const zoomByWidth = (width * 0.78) / (height * Math.max(projectedWidth, 0.001));
    const zoomByHeight = (safeHeight * 0.72) / (height * Math.max(projectedHeight, 0.001));
    const zoom = Math.max(0.25, Math.min(64, zoomByWidth, zoomByHeight));
    return {
      x: node.x + node.w * 0.5,
      y: node.y + node.h * 0.5 - z * 0.5 * Math.tan(pitch),
      zoom,
    };
  }

  private getDepthForNode(nodeIndex: number): number {
    const source = this.sourceInstanceData;
    const indices = this.sourceNodeIndices;
    if (!source || !indices) {
      return 1;
    }
    const index = indices.indexOf(nodeIndex);
    return index < 0 ? 1 : source[index * GPU_NODE_FLOATS + 4];
  }

  private startCameraTransition(x: number, y: number, zoom: number): void {
    this.targetCameraX = x;
    this.targetCameraY = y;
    this.targetZoom = zoom;
    this.cameraTransition = {
      startMs: performance.now(),
      fromX: this.cameraX,
      fromY: this.cameraY,
      fromZoom: this.zoom,
      toX: x,
      toY: y,
      toZoom: zoom,
    };
    this.cameraDirty = true;
    this.invalidateOverlay();
  }

  private returnToOverview(): void {
    this.focusPath = null;
    this.navigation = [{ path: this.volumeRootPath, rootId: 5 }];
    const fit = this.calculateFitCamera(this.targetCameraPitch, this.getMaximumNodeDepth());
    this.overviewZoom = fit.zoom;
    this.rebuildFilteredInstances();
    this.startCameraTransition(fit.cameraX, fit.cameraY, fit.zoom);
    this.onPathChange(this.volumeRootPath, 0);
    this.scheduleViewportRefresh();
  }

  private calculateFitCamera(
    pitch: number,
    maximumDepth: number,
    preferredZoom?: number
  ): { zoom: number; cameraX: number; cameraY: number } {
    const width = Math.max(1, this.canvas.clientWidth);
    const height = Math.max(1, this.canvas.clientHeight);
    const hudBottom = document.querySelector(".hud-stack")?.getBoundingClientRect().bottom ?? 0;
    const legendTop = document.querySelector(".map-legend")?.getBoundingClientRect().top ?? height;
    const labelReserve = this.driveTitle ? DRIVE_LABEL_RESERVE_CSS : 0;
    let safeTop = Math.max(16, hudBottom + 16) + labelReserve;
    let safeBottom = Math.min(height - 16, legendTop - 16);
    if (safeBottom <= safeTop) {
      safeTop = 16;
      safeBottom = height - 16;
    }
    const safeWidth = Math.max(1, width - 32);
    const safeHeight = Math.max(1, safeBottom - safeTop);
    // The overview always frames the die itself, so a scan starts close on the
    // treemap instead of on the whole drive plate that surrounds it.
    const fitWidth = TREEMAP_WORLD_WIDTH;
    const fitHeight = TREEMAP_WORLD_HEIGHT;
    const widthBudget = safeWidth * OVERVIEW_FIT_FRACTION;
    const heightBudget = safeHeight * OVERVIEW_FIT_FRACTION;
    const zoomToFitWidth = widthBudget / (height * fitWidth);
    const zoomToFitHeight = heightBudget / (height * fitHeight);
    const baseZoom = Math.max(0.05, Math.min(zoomToFitWidth, zoomToFitHeight));
    const maximumZ = this.targetExtrusion > 0
      ? hierarchyBase(maximumDepth) + MAX_EXTRUSION_HEIGHT
      : 0;
    const projectedHeight = fitHeight * Math.cos(pitch) + maximumZ * Math.sin(pitch);
    const zoom = preferredZoom ?? Math.max(
      0.05,
      Math.min(64, baseZoom * (fitHeight / Math.max(projectedHeight, 0.1)))
    );
    const safeCenterY = (safeTop + safeBottom) * 0.5;
    const cameraX = 0.5;
    const fitCenterY = 0.5;
    const cameraY =
      fitCenterY -
      (safeCenterY / height - 0.5) / zoom -
      (maximumZ * 0.5 * Math.tan(pitch));
    return { zoom, cameraX, cameraY };
  }

  public resetCamera(): void {
    if (this.viewMode !== "2d") {
      this.setViewMode("2d");
    } else {
      this.targetCameraPitch = 0;
      this.targetExtrusion = 0;
      this.transitionFromPitch = this.cameraPitch;
      this.transitionFromExtrusion = this.extrusion;
      this.transitionStartMs = performance.now();
    }
    this.targetCameraYaw = 0;
    this.orbitVelocityYaw = 0;
    this.orbitVelocityPitch = 0;
    this.navigateToBreadcrumb(0);
    this.frames.invalidate();
  }

  public setViewMode(mode: "2d" | "3d"): void {
    if (mode === this.viewMode) {
      return;
    }

    if (mode === "3d") {
      this.saved2dZoom = this.targetZoom;
      const pitch = (46 * Math.PI) / 180;
      this.targetCameraPitch = pitch;
      this.targetExtrusion = 1;
      const focusedRect = this.navigation[this.navigation.length - 1]?.rect;
      if (this.focusPath && focusedRect) {
        const camera = this.getCameraForNode(focusedRect);
        this.targetCameraX = camera.x;
        this.targetCameraY = camera.y;
        this.targetZoom = camera.zoom;
      } else {
        const fit = this.calculateFitCamera(pitch, this.getMaximumNodeDepth());
        this.targetZoom = fit.zoom;
        this.targetCameraX = fit.cameraX;
        this.targetCameraY = fit.cameraY;
      }
    } else {
      this.targetCameraPitch = 0;
      this.targetExtrusion = 0;
      this.targetCameraYaw = 0;
      const focusedRect = this.navigation[this.navigation.length - 1]?.rect;
      if (this.focusPath && focusedRect) {
        const camera = this.getCameraForNode(focusedRect);
        this.targetCameraX = camera.x;
        this.targetCameraY = camera.y;
        this.targetZoom = camera.zoom;
      } else {
        const fit = this.calculateFitCamera(
          0,
          this.getMaximumNodeDepth(),
          this.saved2dZoom
        );
        this.targetZoom = fit.zoom;
        this.targetCameraX = fit.cameraX;
        this.targetCameraY = fit.cameraY;
      }
      this.orbitVelocityYaw = 0;
      this.orbitVelocityPitch = 0;
    }

    this.viewMode = mode;
    this.cameraTransition = null;
    this.transitionFromPitch = this.cameraPitch;
    this.transitionFromExtrusion = this.extrusion;
    this.transitionStartMs = performance.now();
    this.orbitVelocityYaw = 0;
    this.orbitVelocityPitch = 0;
    this.cameraDirty = true;
    this.invalidateOverlay();
    this.onOrbitHintChange(this.spaceHeld && this.viewMode === "3d");
    this.onViewModeChange(mode);
  }

  public recenterCamera(): void {
    this.targetCameraYaw = 0;
    const pitch =
      this.viewMode === "3d" ? (46 * Math.PI) / 180 : 0;
    this.targetCameraPitch = pitch;
    this.targetExtrusion = this.viewMode === "3d" ? 1 : 0;
    this.transitionFromPitch = this.cameraPitch;
    this.transitionFromExtrusion = this.extrusion;
    this.transitionStartMs = performance.now();
    this.returnToOverview();
  }

  private getMaximumNodeDepth(): number {
    const data = this.sourceInstanceData;
    if (!data) {
      return 1;
    }
    let maximumDepth = 1;
    for (let offset = 0; offset < data.length; offset += GPU_NODE_FLOATS) {
      maximumDepth = Math.max(maximumDepth, data[offset + 4]);
    }
    return maximumDepth;
  }

  private updateZoomHudState(): void {
    const overview = Math.max(0.05, this.overviewZoom);
    const zoomedIntoDie = this.focusPath !== null || this.zoom > overview * 1.45;
    if (zoomedIntoDie === this.zoomedIntoDie) {
      return;
    }
    this.zoomedIntoDie = zoomedIntoDie;
    this.onZoomStateChange(zoomedIntoDie);
  }

  public dispose(): void {
    this.frames.dispose();
    document.removeEventListener("visibilitychange", this.handleVisibilityChange);
    if (this.viewportTimer !== null) {
      window.clearTimeout(this.viewportTimer);
      this.viewportTimer = null;
    }
    this.resizeObserver?.disconnect();
    this.resizeObserver = null;
    window.removeEventListener("keydown", this.handleViewModeKeydown);
    window.removeEventListener("keyup", this.handleViewModeKeyup);
    window.removeEventListener("blur", this.handleWindowBlur);
    this.releaseResources();
  }

  private initPipeline(gl: WebGL2RenderingContext): void {
    this.backgroundProgram = createProgram(
      gl,
      BACKGROUND_VERTEX_SHADER_SOURCE,
      BACKGROUND_FRAGMENT_SHADER_SOURCE
    );
    this.nodeProgram = createProgram(gl, NODE_VERTEX_SHADER_SOURCE, NODE_FRAGMENT_SHADER_SOURCE);
    this.backgroundVao = gl.createVertexArray();
    this.nodeVao = gl.createVertexArray();
    this.boxGeometryBuffer = gl.createBuffer();
    this.instanceBuffer = gl.createBuffer();
    this.nodeHeightBuffer = gl.createBuffer();
    if (
      !this.backgroundVao ||
      !this.nodeVao ||
      !this.boxGeometryBuffer ||
      !this.instanceBuffer ||
      !this.nodeHeightBuffer
    ) {
      throw new Error("Failed to allocate WebGL2 renderer buffers.");
    }

    this.backgroundResolutionLoc = gl.getUniformLocation(this.backgroundProgram, "u_resolution");
    this.backgroundCameraLoc = gl.getUniformLocation(this.backgroundProgram, "u_camera_center");
    this.backgroundAspectLoc = gl.getUniformLocation(this.backgroundProgram, "u_aspect_ratio");
    this.backgroundTimeLoc = gl.getUniformLocation(this.backgroundProgram, "u_time");
    this.backgroundDischargeLoc = gl.getUniformLocation(this.backgroundProgram, "u_discharge_age");
    this.backgroundZoomLoc = gl.getUniformLocation(this.backgroundProgram, "u_zoom");
    this.backgroundStorageStyleLoc = gl.getUniformLocation(this.backgroundProgram, "u_storage_style");
    this.backgroundStorageBoardLoc = gl.getUniformLocation(this.backgroundProgram, "u_storage_board");
    this.backgroundUsbTreemapBoundsLoc = gl.getUniformLocation(
      this.backgroundProgram,
      "u_usb_treemap_bounds"
    );
    this.backgroundUsbLabelChars0Loc = gl.getUniformLocation(
      this.backgroundProgram,
      "u_usb_label_chars0"
    );
    this.backgroundUsbLabelChars1Loc = gl.getUniformLocation(
      this.backgroundProgram,
      "u_usb_label_chars1"
    );
    this.backgroundUsbLabelLengthsLoc = gl.getUniformLocation(
      this.backgroundProgram,
      "u_usb_label_lengths"
    );
    this.backgroundPitchLoc = gl.getUniformLocation(this.backgroundProgram, "u_pitch");
    this.backgroundYawLoc = gl.getUniformLocation(this.backgroundProgram, "u_yaw");
    this.nodeResolutionLoc = gl.getUniformLocation(this.nodeProgram, "u_resolution");
    this.nodeZoomLoc = gl.getUniformLocation(this.nodeProgram, "u_zoom");
    this.nodePitchLoc = gl.getUniformLocation(this.nodeProgram, "u_pitch");
    this.nodeYawLoc = gl.getUniformLocation(this.nodeProgram, "u_yaw");
    this.nodeExtrusionLoc = gl.getUniformLocation(this.nodeProgram, "u_extrusion");
    this.nodeIs3dLoc = gl.getUniformLocation(this.nodeProgram, "u_is_3d");
    this.nodeShadowPassLoc = gl.getUniformLocation(this.nodeProgram, "u_shadow_pass");
    this.nodeContainerRoofPassLoc = gl.getUniformLocation(
      this.nodeProgram,
      "u_container_roof_pass"
    );
    this.nodeViewProjectionLoc = gl.getUniformLocation(this.nodeProgram, "u_view_projection");
    this.nodeTimeLoc = gl.getUniformLocation(this.nodeProgram, "u_time");
    this.nodeDischargeLoc = gl.getUniformLocation(this.nodeProgram, "u_discharge_age");
    this.nodeHighlightJunkLoc = gl.getUniformLocation(this.nodeProgram, "u_highlight_junk");
    this.nodeJunkPulseLoc = gl.getUniformLocation(this.nodeProgram, "u_junk_pulse");
    this.nodeInsetLoc = gl.getUniformLocation(this.nodeProgram, "u_inset_px");

    gl.bindVertexArray(this.nodeVao);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.boxGeometryBuffer);
    gl.bufferData(gl.ARRAY_BUFFER, BOX_GEOMETRY, gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 3, gl.FLOAT, false, 24, 0);
    gl.enableVertexAttribArray(3);
    gl.vertexAttribPointer(3, 3, gl.FLOAT, false, 24, 12);

    gl.bindBuffer(gl.ARRAY_BUFFER, this.instanceBuffer);
    gl.bufferData(gl.ARRAY_BUFFER, this.instanceCapacityBytes, gl.DYNAMIC_DRAW);
    gl.enableVertexAttribArray(1);
    gl.vertexAttribPointer(1, 4, gl.FLOAT, false, INSTANCE_STRIDE_BYTES, 0);
    gl.vertexAttribDivisor(1, 1);
    gl.enableVertexAttribArray(2);
    gl.vertexAttribPointer(2, 4, gl.FLOAT, false, INSTANCE_STRIDE_BYTES, 16);
    gl.vertexAttribDivisor(2, 1);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.nodeHeightBuffer);
    gl.bufferData(gl.ARRAY_BUFFER, this.nodeHeightCapacityBytes, gl.DYNAMIC_DRAW);
    gl.enableVertexAttribArray(4);
    gl.vertexAttribPointer(4, 1, gl.FLOAT, false, Float32Array.BYTES_PER_ELEMENT, 0);
    gl.vertexAttribDivisor(4, 1);
    gl.bindVertexArray(null);
    gl.bindBuffer(gl.ARRAY_BUFFER, null);
    gl.enable(gl.DEPTH_TEST);
    gl.depthFunc(gl.LEQUAL);
    gl.clearDepth(1);
    gl.enable(gl.CULL_FACE);
    gl.cullFace(gl.BACK);
    gl.frontFace(gl.CW);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
    this.nodesDirty = true;
  }

  private releaseResources(): void {
    const gl = this.gl;
    if (!gl) {
      return;
    }
    if (this.backgroundVao) gl.deleteVertexArray(this.backgroundVao);
    if (this.nodeVao) gl.deleteVertexArray(this.nodeVao);
    if (this.boxGeometryBuffer) gl.deleteBuffer(this.boxGeometryBuffer);
    if (this.instanceBuffer) gl.deleteBuffer(this.instanceBuffer);
    if (this.nodeHeightBuffer) gl.deleteBuffer(this.nodeHeightBuffer);
    if (this.backgroundProgram) gl.deleteProgram(this.backgroundProgram);
    if (this.nodeProgram) gl.deleteProgram(this.nodeProgram);
    this.backgroundVao = null;
    this.nodeVao = null;
    this.boxGeometryBuffer = null;
    this.instanceBuffer = null;
    this.nodeHeightBuffer = null;
    this.backgroundProgram = null;
    this.nodeProgram = null;
  }

  private bindEvents(): void {
    this.resizeObserver = new ResizeObserver(() => {
      this.syncCanvasSize();
      this.scheduleViewportRefresh();
    });
    this.resizeObserver.observe(this.canvas);
    this.canvas.addEventListener("wheel", this.handleWheel, { passive: false });
    this.canvas.addEventListener("pointermove", this.handlePointerMove);
    this.canvas.addEventListener("pointerdown", this.handlePointerDown);
    this.canvas.addEventListener("pointerup", this.handlePointerUp);
    this.canvas.addEventListener("pointercancel", this.handlePointerUp);
    this.canvas.addEventListener("pointerleave", this.handlePointerLeave);
    this.canvas.addEventListener("click", this.handleClick);
    this.canvas.addEventListener("contextmenu", this.handleContextMenu);
    window.addEventListener("keydown", this.handleViewModeKeydown);
    window.addEventListener("keyup", this.handleViewModeKeyup);
    window.addEventListener("blur", this.handleWindowBlur);
    document.addEventListener("visibilitychange", this.handleVisibilityChange);
    this.canvas.addEventListener("webglcontextlost", (event) => {
      event.preventDefault();
      this.contextLost = true;
      this.updateFrameVisibility();
      this.onStatusChange("Warning — WebGL2 Context Lost", false);
    });
    this.canvas.addEventListener("webglcontextrestored", () => {
      if (!this.gl) {
        return;
      }
      this.contextLost = false;
      this.initPipeline(this.gl);
      this.syncCanvasSize();
      this.invalidateOverlay();
      this.updateFrameVisibility();
      this.onStatusChange("Ready — WebGL2 Online", true);
    });
  }

  private readonly handleWheel = (event: WheelEvent): void => {
    event.preventDefault();
    const bounds = this.canvas.getBoundingClientRect();
    if (bounds.width <= 0 || bounds.height <= 0) {
      return;
    }
    const cursorX = (event.clientX - bounds.left) / bounds.width - 0.5;
    const cursorY = (event.clientY - bounds.top) / bounds.height - 0.5;
    const aspectRatio = bounds.width / bounds.height;
    const nextZoom = Math.min(64.0, Math.max(0.05, this.targetZoom * Math.exp(-event.deltaY * 0.001)));
    const cosPitch = Math.max(Math.cos(this.targetCameraPitch), 0.2);
    const cosYaw = Math.cos(this.targetCameraYaw);
    const sinYaw = Math.sin(this.targetCameraYaw);
    const anchorRotatedX = (cursorX * aspectRatio) / this.targetZoom;
    const anchorRotatedY = -cursorY / (this.targetZoom * cosPitch);
    const anchorOffsetX = cosYaw * anchorRotatedX + sinYaw * anchorRotatedY;
    const anchorOffsetY = -sinYaw * anchorRotatedX + cosYaw * anchorRotatedY;
    const anchorWorldX = this.targetCameraX + anchorOffsetX;
    const anchorWorldY = this.targetCameraY - anchorOffsetY;
    const nextRotatedX = (cursorX * aspectRatio) / nextZoom;
    const nextRotatedY = -cursorY / (nextZoom * cosPitch);
    const nextOffsetX = cosYaw * nextRotatedX + sinYaw * nextRotatedY;
    const nextOffsetY = -sinYaw * nextRotatedX + cosYaw * nextRotatedY;
    this.targetCameraX = anchorWorldX - nextOffsetX;
    this.targetCameraY = anchorWorldY + nextOffsetY;
    this.targetZoom = nextZoom;
    this.cameraTransition = null;
    this.frames.invalidate();
    if (this.focusPath && nextZoom <= Math.max(0.05, this.overviewZoom * 1.12)) {
      this.returnToOverview();
    }
  };

  private readonly handlePointerMove = (event: PointerEvent): void => {
    const gesture = this.pointerGesture;
    if (gesture?.pointerId === event.pointerId) {
      const deltaX = event.clientX - gesture.x;
      const deltaY = event.clientY - gesture.y;
      gesture.x = event.clientX;
      gesture.y = event.clientY;
      gesture.movedDistance = Math.max(
        gesture.movedDistance,
        Math.hypot(event.clientX - gesture.startX, event.clientY - gesture.startY)
      );
      if (gesture.mode === "context") {
        return;
      }
      if (gesture.mode === "orbit") {
        const elapsedMs = Math.max(event.timeStamp - gesture.lastTimeMs, 8);
        const yawDelta = deltaX * 0.007;
        const pitchDelta = -deltaY * 0.006;
        this.targetCameraYaw += yawDelta;
        this.targetCameraPitch = Math.max(
          (12 * Math.PI) / 180,
          Math.min((78 * Math.PI) / 180, this.targetCameraPitch + pitchDelta)
        );
        this.orbitVelocityYaw = Math.max(-1.5, Math.min(1.5, (yawDelta / elapsedMs) * 70));
        this.orbitVelocityPitch = Math.max(-1.5, Math.min(1.5, (pitchDelta / elapsedMs) * 70));
        gesture.lastTimeMs = event.timeStamp;
      } else {
        this.panCamera(deltaX, deltaY);
      }
      this.cameraTransition = null;
      this.transitionStartMs = -1;
      this.cameraDirty = true;
      this.invalidateOverlay();
      return;
    }
    this.onNodeHover(this.hitTest(event), event.clientX, event.clientY);
  };

  private readonly handlePointerDown = (event: PointerEvent): void => {
    if (event.button !== 0 && event.button !== 1 && event.button !== 2) {
      return;
    }
    event.preventDefault();
    let mode: "pan" | "orbit" | "context" = "pan";
    if (event.button === 2) {
      mode = "context";
    } else if (this.viewMode === "3d" && (event.button === 1 || this.spaceHeld)) {
      mode = "orbit";
    }
    this.pointerGesture = {
      pointerId: event.pointerId,
      button: event.button,
      mode,
      startX: event.clientX,
      startY: event.clientY,
      x: event.clientX,
      y: event.clientY,
      lastTimeMs: event.timeStamp,
      movedDistance: 0,
    };
    if (mode === "orbit") {
      this.orbitVelocityYaw = 0;
      this.orbitVelocityPitch = 0;
    }
    this.canvas.setPointerCapture(event.pointerId);
  };

  private readonly handlePointerUp = (event: PointerEvent): void => {
    const gesture = this.pointerGesture;
    if (gesture?.pointerId !== event.pointerId) {
      return;
    }
    if (gesture.movedDistance >= 4) {
      this.suppressClickUntilMs = performance.now() + 180;
    }
    if (gesture.mode === "context") {
      this.suppressNativeContextUntil = performance.now() + 500;
      if (gesture.movedDistance < 4) {
        this.onNodeContextMenu(this.hitTest(event), event.clientX, event.clientY);
      }
    }
    if (this.canvas.hasPointerCapture(event.pointerId)) {
      this.canvas.releasePointerCapture(event.pointerId);
    }
    this.pointerGesture = null;
    if (gesture.mode === "orbit") this.frames.invalidate();
  };

  private readonly handlePointerLeave = (): void => {
    if (!this.pointerGesture) {
      this.onNodeHover(null, 0, 0);
    }
  };

  private panCamera(deltaX: number, deltaY: number): void {
    const zoomHeight = Math.max(this.zoom * this.pixelHeight, 1);
    const cosPitch = Math.max(Math.cos(this.cameraPitch), 0.2);
    const rotatedX = deltaX / zoomHeight;
    const rotatedY = -deltaY / (zoomHeight * cosPitch);
    const cosYaw = Math.cos(this.cameraYaw);
    const sinYaw = Math.sin(this.cameraYaw);
    this.targetCameraX -= cosYaw * rotatedX + sinYaw * rotatedY;
    this.targetCameraY -= sinYaw * rotatedX - cosYaw * rotatedY;
  }

  private readonly handleViewModeKeydown = (event: KeyboardEvent): void => {
    if (event.ctrlKey || event.altKey || event.metaKey) {
      return;
    }
    const target = event.target;
    const isTextEntry =
      target instanceof HTMLElement &&
      (target.isContentEditable || target.matches("input, textarea, select, [role='textbox']"));
    if (event.code === "Space") {
      if (!isTextEntry && this.viewMode === "3d") {
        event.preventDefault();
        if (!this.spaceHeld) {
          this.spaceHeld = true;
          this.onOrbitHintChange(true);
        }
      }
      return;
    }
    if (
      target instanceof HTMLElement &&
      (target.isContentEditable ||
        target.matches("input, textarea, select, [role='textbox'], button"))
    ) {
      return;
    }
    if (event.key === "3") {
      event.preventDefault();
      this.setViewMode(this.viewMode === "2d" ? "3d" : "2d");
    } else if (event.key === "Tab" && target === this.canvas) {
      this.setViewMode(this.viewMode === "2d" ? "3d" : "2d");
    }
  };

  private readonly handleViewModeKeyup = (event: KeyboardEvent): void => {
    if (event.code === "Space" && this.spaceHeld) {
      event.preventDefault();
      this.spaceHeld = false;
      this.onOrbitHintChange(false);
    }
  };

  private readonly handleWindowBlur = (): void => {
    this.spaceHeld = false;
    this.onOrbitHintChange(false);
    this.pointerGesture = null;
    this.orbitVelocityYaw = 0;
    this.orbitVelocityPitch = 0;
  };

  private readonly handleClick = (event: MouseEvent): void => {
    if (performance.now() < this.suppressClickUntilMs) {
      return;
    }
    const node = this.hitTest(event);
    this.selectedNodeIndex = node ? node.nodeIndex : null;
    this.invalidateOverlay();
    this.rebuildFilteredInstances();
    this.onNodeSelect(node, event.clientX, event.clientY);
  };

  private readonly handleContextMenu = (event: MouseEvent): void => {
    event.preventDefault();
    if (
      this.pointerGesture?.mode === "context" ||
      performance.now() < this.suppressNativeContextUntil
    ) {
      return;
    }
    this.onNodeContextMenu(this.hitTest(event), event.clientX, event.clientY);
  };

  private hitTest(event: MouseEvent): GpuNodeRect | null {
    const data = this.instanceData;
    const bounds = this.canvas.getBoundingClientRect();
    if (!data || bounds.width <= 0 || bounds.height <= 0) {
      return null;
    }
    const createNodeRect = (offset: number): GpuNodeRect => {
      const labelIndex = offset / GPU_NODE_FLOATS;
      const metadata = this.instanceNodeMetadata[labelIndex];
      return {
        nodeIndex: this.instanceNodeIndices[labelIndex],
        parentNodeIndex: metadata?.parentNodeIndex ?? 5,
        x: data[offset],
        y: data[offset + 1],
        w: data[offset + 2],
        h: data[offset + 3],
        name: metadata?.name ?? "",
        sizeBytes: metadata?.sizeBytes ?? 0,
        path: metadata?.path ?? "",
        category: metadata?.category ?? "User Data",
        largeMediaGlow: Math.floor(data[offset + 6] / 512) % 2 === 1,
        criticalPackage: Math.floor(data[offset + 6] / 1024) % 2 === 1,
        packageFile: Math.floor(data[offset + 6] / 2048) % 2 === 1,
        junk: metadata?.junk ?? false,
        reclaimable: metadata?.reclaimable ?? false,
        isAggregate: metadata?.isAggregate ?? false,
        isDirectory: metadata?.isDirectory ?? false,
        diffKind: metadata?.diffKind ?? 0,
        deltaBytes: metadata?.deltaBytes ?? 0,
        win32Protected: metadata?.win32Protected ?? false,
        win32ProtectedFolder: metadata?.win32ProtectedFolder ?? false,
      };
    };

    if (this.viewMode === "3d") {
      const pixelX = ((event.clientX - bounds.left) / bounds.width) * this.pixelWidth;
      const pixelY = ((event.clientY - bounds.top) / bounds.height) * this.pixelHeight;
      let closestNode: GpuNodeRect | null = null;
      let closestDepth = Number.POSITIVE_INFINITY;
      for (let offset = 0; offset < data.length; offset += GPU_NODE_FLOATS) {
        const labelIndex = offset / GPU_NODE_FLOATS;
        const metadata = this.instanceNodeMetadata[labelIndex];
        if (!metadata) {
          continue;
        }
        const x = data[offset];
        const y = data[offset + 1];
        const right = x + data[offset + 2];
        const bottom = y + data[offset + 3];
        const z =
          (hierarchyBase(data[offset + 4]) + extrusionHeight(metadata.sizeBytes)) *
          this.extrusion;
        const roof = [
          projectPoint(this.viewProjectionMatrix, x, y, z, this.pixelWidth, this.pixelHeight),
          projectPoint(this.viewProjectionMatrix, right, y, z, this.pixelWidth, this.pixelHeight),
          projectPoint(this.viewProjectionMatrix, right, bottom, z, this.pixelWidth, this.pixelHeight),
          projectPoint(this.viewProjectionMatrix, x, bottom, z, this.pixelWidth, this.pixelHeight),
        ];
        if (!pointInPolygon(pixelX, pixelY, roof)) {
          continue;
        }
        const depth = roof.reduce((sum, point) => sum + point.depth, 0) / roof.length;
        if (depth < closestDepth) {
          closestDepth = depth;
          closestNode = createNodeRect(offset);
        }
      }
      return closestNode;
    }

    const aspectRatio = bounds.width / bounds.height;
    const worldX =
      this.cameraX + (((event.clientX - bounds.left) / bounds.width - 0.5) * aspectRatio) / this.zoom;
    const worldY =
      this.cameraY + ((event.clientY - bounds.top) / bounds.height - 0.5) / this.zoom;
    const minimumHeaderWorld = 28 / Math.max(1, this.pixelHeight * this.zoom);
    for (let offset = data.length - GPU_NODE_FLOATS; offset >= 0; offset -= GPU_NODE_FLOATS) {
      const node = createNodeRect(offset);
      if (!node.isDirectory) {
        continue;
      }
      const headerHeight = Math.min(
        node.h * 0.45,
        Math.max(node.h * 0.06, minimumHeaderWorld)
      );
      if (
        worldX >= node.x &&
        worldX <= node.x + node.w &&
        worldY >= node.y &&
        worldY <= node.y + headerHeight
      ) {
        return node;
      }
    }
    for (let offset = data.length - GPU_NODE_FLOATS; offset >= 0; offset -= GPU_NODE_FLOATS) {
      const x = data[offset];
      const y = data[offset + 1];
      const w = data[offset + 2];
      const h = data[offset + 3];
      if (worldX >= x && worldX <= x + w && worldY >= y && worldY <= y + h) {
        return createNodeRect(offset);
      }
    }
    return null;
  }

  private rebuildFilteredInstances(): void {
    const source = this.sourceInstanceData;
    const sourceNodeIndices = this.sourceNodeIndices;
    const sourceNodeMetadata = this.sourceNodeMetadata;
    if (!source || !sourceNodeIndices || !sourceNodeMetadata) {
      this.instanceData = null;
      this.instanceHeights = null;
      this.instanceCount = 0;
      this.instanceNodeIndices = [];
      this.instanceNodeMetadata = [];
      this.nodesDirty = true;
      this.invalidateOverlay();
      return;
    }
    const visible: number[] = [];
    const visibleNodeIndices: number[] = [];
    const visibleNodeMetadata: GpuNodeMetadata[] = [];
    const visibleHeights: number[] = [];
    for (let offset = 0; offset < source.length; offset += GPU_NODE_FLOATS) {
      if (!this.visibleCategories.has(Math.round(source[offset + 5]))) {
        continue;
      }
      const index = offset / GPU_NODE_FLOATS;
      const metadata = sourceNodeMetadata[index];
      if (!metadata || sourceNodeIndices[index] === undefined) {
        continue;
      }
      visibleNodeIndices.push(sourceNodeIndices[index]);
      visibleNodeMetadata.push(metadata);
      visibleHeights.push(extrusionHeight(metadata.sizeBytes));
      for (let field = 0; field < GPU_NODE_FLOATS; field += 1) {
        visible.push(source[offset + field]);
      }
      if (!isWithinFocus(metadata.path, this.focusPath)) {
        visible[visible.length - GPU_NODE_FLOATS + 6] += GPU_FLAG_CONTEXT_DIMMED;
      }
    }
    const filtered = new Float32Array(visible);
    for (let offset = 0; offset < filtered.length; offset += GPU_NODE_FLOATS) {
      if (visibleNodeIndices[offset / GPU_NODE_FLOATS] === this.selectedNodeIndex) {
        filtered[offset + 6] += 8;
      }
    }
    this.instanceData = filtered;
    this.instanceHeights = new Float32Array(visibleHeights);
    this.instanceNodeIndices = visibleNodeIndices;
    this.instanceNodeMetadata = visibleNodeMetadata;
    this.instanceCount = filtered.length / GPU_NODE_FLOATS;
    this.nodesDirty = true;
    this.invalidateOverlay();
  }

  private syncCanvasSize(): void {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const nextWidth = Math.max(1, Math.floor(this.canvas.clientWidth * dpr));
    const nextHeight = Math.max(1, Math.floor(this.canvas.clientHeight * dpr));
    if (nextWidth !== this.pixelWidth || nextHeight !== this.pixelHeight) {
      this.pixelWidth = nextWidth;
      this.pixelHeight = nextHeight;
      this.canvas.width = nextWidth;
      this.canvas.height = nextHeight;
      this.labelCanvas.width = nextWidth;
      this.labelCanvas.height = nextHeight;
      this.gl?.viewport(0, 0, nextWidth, nextHeight);
      this.invalidateOverlay();
    }
  }

  private invalidateOverlay(): void {
    this.overlayDirty = true;
    this.junkVisibilityDirty = true;
    this.frames.invalidate();
  }

  private updateFrameVisibility(): void {
    this.frames.setVisible(this.gl !== null && !this.contextLost && this.dieVisible && !document.hidden);
  }

  private readonly handleVisibilityChange = (): void => {
    this.updateFrameVisibility();
    if (document.hidden) {
      if (this.viewportTimer !== null) {
        window.clearTimeout(this.viewportTimer);
        this.viewportTimer = null;
      }
    } else {
      this.syncCanvasSize();
      this.invalidateOverlay();
      this.scheduleViewportRefresh();
    }
  };

  private scheduleViewportRefresh(): void {
    if (document.hidden || !("__TAURI_INTERNALS__" in window)) {
      return;
    }
    this.viewportRevision += 1;
    if (this.viewportTimer !== null) {
      window.clearTimeout(this.viewportTimer);
    }
    this.viewportTimer = window.setTimeout(() => {
      this.viewportTimer = null;
      void this.fetchVisibleGpuNodes();
    }, 100);
  }

  private getLayoutViewport(): {
    left: number;
    top: number;
    right: number;
    bottom: number;
    zoom: number;
    viewportWidth: number;
    viewportHeight: number;
  } {
    const aspectRatio = this.pixelWidth / Math.max(1, this.pixelHeight);
    const useTiltedBounds =
      this.viewMode === "3d" || this.cameraPitch > 0.001 || this.targetCameraPitch > 0.001;
    const pitch = useTiltedBounds ? this.cameraPitch : 0;
    const yaw = useTiltedBounds ? this.cameraYaw : 0;
    const cosPitch = Math.max(Math.cos(pitch), 0.2);
    const sinPitch = Math.sin(pitch);
    const cosYaw = Math.cos(yaw);
    const sinYaw = Math.sin(yaw);
    const maximumZ =
      useTiltedBounds
        ? (hierarchyBase(this.getMaximumNodeDepth()) + MAX_EXTRUSION_HEIGHT) *
          Math.max(this.extrusion, this.targetExtrusion)
        : 0;
    const bounds = {
      left: Number.POSITIVE_INFINITY,
      top: Number.POSITIVE_INFINITY,
      right: Number.NEGATIVE_INFINITY,
      bottom: Number.NEGATIVE_INFINITY,
    };
    for (const ndcX of [-1, 1]) {
      for (const ndcY of [-1, 1]) {
        for (const z of [0, maximumZ]) {
          const rotatedX = (ndcX * aspectRatio) / (2 * this.zoom);
          const rotatedY =
            (ndcY / (2 * this.zoom) - z * sinPitch) / cosPitch;
          const x =
            this.cameraX + cosYaw * rotatedX + sinYaw * rotatedY;
          const y =
            this.cameraY - (-sinYaw * rotatedX + cosYaw * rotatedY);
          bounds.left = Math.min(bounds.left, x);
          bounds.right = Math.max(bounds.right, x);
          bounds.top = Math.min(bounds.top, y);
          bounds.bottom = Math.max(bounds.bottom, y);
        }
      }
    }
    return {
      ...bounds,
      zoom: this.zoom * cosPitch,
      viewportWidth: this.pixelWidth,
      viewportHeight: this.pixelHeight,
    };
  }

  private async fetchVisibleGpuNodes(): Promise<void> {
    if (this.requestInFlight) {
      this.refreshAfterRequest = true;
      return;
    }
    this.requestInFlight = true;
    const revision = this.viewportRevision;
    const viewport = this.getLayoutViewport();
    let requestedLayoutRevision: number | null = null;
    try {
      requestedLayoutRevision = await invoke<number>("get_gpu_layout_revision");
      const [buffer, metadata] = await Promise.all([
        invoke<ArrayBuffer>("get_visible_gpu_nodes", { viewport }),
        invoke<GpuNodeMetadataBuffers>("get_visible_gpu_node_metadata", { viewport }),
      ]);
      const latestLayoutRevision = await invoke<number>("get_gpu_layout_revision");
      if (
        isStaleLayoutRevision(requestedLayoutRevision, latestLayoutRevision) ||
        isStaleLayoutRevision(requestedLayoutRevision, metadata.layoutRevision)
      ) {
        this.refreshAfterRequest = true;
        return;
      }
      if (revision === this.viewportRevision) {
        this.setGpuNodeBuffer(buffer, metadata);
        if (this.gpuErrorActive) {
          this.gpuErrorActive = false;
          this.onStatusChange("Ready — WebGL2 Online", true);
        }
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (message.includes("GPU metadata is temporarily unavailable")) {
        this.refreshAfterRequest = true;
        return;
      }
      if (requestedLayoutRevision !== null) {
        try {
          const currentLayoutRevision = await invoke<number>("get_gpu_layout_revision");
          if (currentLayoutRevision !== requestedLayoutRevision) {
            this.refreshAfterRequest = true;
            return;
          }
        } catch (revisionError) {
          const revisionMessage =
            revisionError instanceof Error ? revisionError.message : String(revisionError);
          this.gpuErrorActive = true;
          this.onStatusChange(
            `GPU layout error: ${message}; layout revision check failed: ${revisionMessage}`,
            false
          );
          this.cancelLoading();
          return;
        }
      }
      this.gpuErrorActive = true;
      this.onStatusChange(`GPU layout error: ${message}`, false);
      this.cancelLoading();
    } finally {
      this.requestInFlight = false;
      if (this.refreshAfterRequest) {
        this.refreshAfterRequest = false;
        this.scheduleViewportRefresh();
      }
    }
  }

  private setGpuNodeBuffer(buffer: ArrayBuffer, metadata: GpuNodeMetadataBuffers): void {
    const instanceData = wrapGpuNodeBuffer(buffer);
    const nodeCount = instanceData.length / GPU_NODE_FLOATS;
    validateGpuNodeMetadataBuffers(nodeCount, metadata);
    if (this.dischargeStartSec >= 0 &&
        (performance.now() - this.startTimeMs) * 0.001 - this.dischargeStartSec < 0.55) {
      this.pendingDischargeBuffer = { buffer, metadata };
      return;
    }
    this.applyGpuNodeBuffer(instanceData, metadata);
  }

  private applyGpuNodeBuffer(
    instanceData: Float32Array,
    metadataBuffers: GpuNodeMetadataBuffers
  ): void {
    const nodeCount = instanceData.length / GPU_NODE_FLOATS;
    validateGpuNodeMetadataBuffers(nodeCount, metadataBuffers);
    const metadata: GpuNodeMetadata[] = metadataBuffers.labels.map((label, index) =>
      parseGpuNodeLabel(label, index)
    );
    if (metadata.length !== nodeCount) {
      throw new Error("Visible GPU metadata count does not match the node buffer.");
    }
    this.sourceInstanceData = instanceData;
    this.updateUsbTreemapBounds(instanceData);
    this.sourceNodeIndices = metadataBuffers.indices;
    this.sourceNodeMetadata = metadata;
    this.rebuildFilteredInstances();
    this.hasFreshBuffer = true;
    if (this.pendingFocusNodeIndex !== null) {
      const pending = this.pendingFocusNodeIndex;
      this.pendingFocusNodeIndex = null;
      this.focusIndexedNode(pending);
    }
  }

  /**
   * Converts the outer bounds of the visible node buffer into the USB design space
   * so the shader can anchor the chip traces on the real treemap edges.
   */
  private updateUsbTreemapBounds(instanceData: Float32Array): void {
    let minX = Number.POSITIVE_INFINITY;
    let minY = Number.POSITIVE_INFINITY;
    let maxX = Number.NEGATIVE_INFINITY;
    let maxY = Number.NEGATIVE_INFINITY;
    for (let offset = 0; offset < instanceData.length; offset += GPU_NODE_FLOATS) {
      const width = instanceData[offset + 2];
      const height = instanceData[offset + 3];
      if (!(width > 0) || !(height > 0)) {
        continue;
      }
      const x = instanceData[offset];
      const y = instanceData[offset + 1];
      minX = Math.min(minX, x);
      minY = Math.min(minY, y);
      maxX = Math.max(maxX, x + width);
      maxY = Math.max(maxY, y + height);
    }
    if (!Number.isFinite(minX) || !Number.isFinite(minY)) {
      this.usbTreemapBounds = [
        USB_TREEMAP_BOUNDS_DEFAULT[0],
        USB_TREEMAP_BOUNDS_DEFAULT[1],
        USB_TREEMAP_BOUNDS_DEFAULT[2],
        USB_TREEMAP_BOUNDS_DEFAULT[3],
      ];
      return;
    }
    this.usbTreemapBounds = [
      STORAGE_USB_DESIGN_ORIGIN_X + minX * STORAGE_USB_DESIGN_SCALE,
      STORAGE_USB_DESIGN_ORIGIN_Y + minY * STORAGE_USB_DESIGN_SCALE,
      STORAGE_USB_DESIGN_ORIGIN_X + maxX * STORAGE_USB_DESIGN_SCALE,
      STORAGE_USB_DESIGN_ORIGIN_Y + maxY * STORAGE_USB_DESIGN_SCALE,
    ];
  }

  private renderFrame(nowMs: number): "idle" | "pulse" | "motion" {
    const gl = this.gl;
    if (
      this.contextLost ||
      !gl ||
      !this.backgroundProgram ||
      !this.nodeProgram ||
      !this.backgroundVao ||
      !this.nodeVao
    ) {
      return "idle";
    }

    const elapsedSec = (nowMs - this.startTimeMs) * 0.001;
    const deltaSec = Math.min((nowMs - this.lastFrameMs) * 0.001, 0.05);
    this.lastFrameMs = nowMs;
    const damping = 1.0 - Math.exp(-deltaSec * 12.0);
    if (this.pointerGesture?.mode !== "orbit") {
      if (Math.abs(this.orbitVelocityYaw) > 0.0001) {
        this.targetCameraYaw += this.orbitVelocityYaw * deltaSec;
      }
      if (Math.abs(this.orbitVelocityPitch) > 0.0001) {
        this.targetCameraPitch = Math.max(
          (12 * Math.PI) / 180,
          Math.min(
            (78 * Math.PI) / 180,
            this.targetCameraPitch + this.orbitVelocityPitch * deltaSec
          )
        );
      }
      const inertiaDamping = Math.exp(-deltaSec * 6.0);
      this.orbitVelocityYaw *= inertiaDamping;
      this.orbitVelocityPitch *= inertiaDamping;
    }
    const previousX = this.cameraX;
    const previousY = this.cameraY;
    const previousZoom = this.zoom;
    const previousPitch = this.cameraPitch;
    const previousYaw = this.cameraYaw;
    const previousExtrusion = this.extrusion;
    if (this.cameraTransition) {
      const transition = this.cameraTransition;
      const progress = Math.min(1, (nowMs - transition.startMs) / 420);
      const eased = 1 - (1 - progress) ** 3;
      this.cameraX = transition.fromX + (transition.toX - transition.fromX) * eased;
      this.cameraY = transition.fromY + (transition.toY - transition.fromY) * eased;
      this.zoom = transition.fromZoom + (transition.toZoom - transition.fromZoom) * eased;
      if (progress >= 1) {
        this.cameraTransition = null;
      }
    } else {
      this.cameraX += (this.targetCameraX - this.cameraX) * damping;
      this.cameraY += (this.targetCameraY - this.cameraY) * damping;
      this.zoom += (this.targetZoom - this.zoom) * damping;
    }
    if (this.transitionStartMs >= 0) {
      const progress = Math.min(1, (nowMs - this.transitionStartMs) / 450);
      const eased = 1 - (1 - progress) ** 3;
      this.cameraPitch =
        this.transitionFromPitch + (this.targetCameraPitch - this.transitionFromPitch) * eased;
      this.extrusion =
        this.transitionFromExtrusion +
        (this.targetExtrusion - this.transitionFromExtrusion) * eased;
      if (progress >= 1) {
        this.transitionStartMs = -1;
      }
    } else {
      this.cameraPitch += (this.targetCameraPitch - this.cameraPitch) * damping;
      this.extrusion += (this.targetExtrusion - this.extrusion) * damping;
    }
    this.cameraYaw += (this.targetCameraYaw - this.cameraYaw) * damping;
    const settled =
      this.cameraTransition === null &&
      this.transitionStartMs < 0 &&
      (this.pointerGesture?.mode === "orbit" ||
        (Math.abs(this.orbitVelocityYaw) <= 0.0001 && Math.abs(this.orbitVelocityPitch) <= 0.0001)) &&
      Math.abs(this.targetCameraX - this.cameraX) < 0.0001 &&
      Math.abs(this.targetCameraY - this.cameraY) < 0.0001 &&
      Math.abs(this.targetZoom - this.zoom) < 0.0001 &&
      Math.abs(this.targetCameraPitch - this.cameraPitch) < 0.0001 &&
      Math.abs(this.targetCameraYaw - this.cameraYaw) < 0.0001 &&
      Math.abs(this.targetExtrusion - this.extrusion) < 0.0001;
    if (settled) {
      this.cameraX = this.targetCameraX;
      this.cameraY = this.targetCameraY;
      this.zoom = this.targetZoom;
      this.cameraPitch = this.targetCameraPitch;
      this.cameraYaw = this.targetCameraYaw;
      this.extrusion = this.targetExtrusion;
    }
    if (
      previousX !== this.cameraX || previousY !== this.cameraY || previousZoom !== this.zoom ||
      previousPitch !== this.cameraPitch || previousYaw !== this.cameraYaw ||
      previousExtrusion !== this.extrusion
    ) {
      this.cameraDirty = true;
      this.overlayDirty = true;
      this.junkVisibilityDirty = true;
    }
    this.updateZoomHudState();
    updateViewProjection(
      this.viewProjectionMatrix,
      this.cameraX,
      this.cameraY,
      this.zoom,
      this.pixelWidth / Math.max(1, this.pixelHeight),
      this.cameraPitch,
      this.cameraYaw
    );
    if (
      this.cameraDirty &&
      this.viewportTimer === null &&
      nowMs - this.lastViewportRefreshMs >= 150
    ) {
      this.lastViewportRefreshMs = nowMs;
      this.scheduleViewportRefresh();
    }
    if (settled && this.cameraDirty) {
      this.cameraDirty = false;
      this.scheduleViewportRefresh();
    }

    const dischargeAge =
      this.dischargeStartSec < 0 || elapsedSec - this.dischargeStartSec >= 1.2
        ? -1
        : elapsedSec - this.dischargeStartSec;
    const moving = !settled || dischargeAge >= 0;
    if (moving || this.wasMoving) {
      this.sceneTimeSec = elapsedSec;
    }
    this.wasMoving = moving;
    if (!moving && this.junkVisibilityDirty) {
      this.visibleJunk = this.hasVisibleJunk();
      this.junkVisibilityDirty = false;
    }
    const render3d =
      this.viewMode === "3d" || this.extrusion > 0.001 || this.cameraPitch > 0.001;
    gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
    gl.disable(gl.DEPTH_TEST);
    gl.disable(gl.CULL_FACE);
    gl.useProgram(this.backgroundProgram);
    gl.bindVertexArray(this.backgroundVao);
    gl.uniform2f(this.backgroundResolutionLoc, this.pixelWidth, this.pixelHeight);
    gl.uniform2f(this.backgroundCameraLoc, this.cameraX, this.cameraY);
    gl.uniform1f(this.backgroundAspectLoc, this.pixelWidth / this.pixelHeight);
    gl.uniform1f(this.backgroundTimeLoc, this.sceneTimeSec);
    gl.uniform1f(this.backgroundDischargeLoc, dischargeAge);
    gl.uniform1f(this.backgroundZoomLoc, this.zoom);
    const storageBoardStrength = this.getStorageBoardStrength();
    gl.uniform1f(this.backgroundStorageStyleLoc, this.storageStyle);
    gl.uniform1f(this.backgroundStorageBoardLoc, storageBoardStrength);
    gl.uniform4f(
      this.backgroundUsbTreemapBoundsLoc,
      ...this.usbTreemapBounds
    );
    gl.uniform1iv(this.backgroundUsbLabelChars0Loc, this.usbChipLabelChars0);
    gl.uniform1iv(this.backgroundUsbLabelChars1Loc, this.usbChipLabelChars1);
    gl.uniform2f(
      this.backgroundUsbLabelLengthsLoc,
      this.usbChipLabelLengths[0],
      this.usbChipLabelLengths[1]
    );
    gl.uniform1f(this.backgroundPitchLoc, this.cameraPitch);
    gl.uniform1f(this.backgroundYawLoc, this.cameraYaw);
    gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);

    gl.clear(gl.DEPTH_BUFFER_BIT);
    gl.enable(gl.CULL_FACE);
    if (render3d) {
      gl.enable(gl.DEPTH_TEST);
      gl.depthFunc(gl.LEQUAL);
    }
    gl.useProgram(this.nodeProgram);
    gl.bindVertexArray(this.nodeVao);
    gl.uniform2f(this.nodeResolutionLoc, this.pixelWidth, this.pixelHeight);
    gl.uniform1f(this.nodeZoomLoc, this.zoom);
    gl.uniform1f(this.nodePitchLoc, this.cameraPitch);
    gl.uniform1f(this.nodeYawLoc, this.cameraYaw);
    gl.uniform1f(this.nodeExtrusionLoc, this.extrusion);
    gl.uniform1f(this.nodeIs3dLoc, render3d ? 1 : 0);
    gl.uniform1f(this.nodeShadowPassLoc, render3d ? 1 : 0);
    gl.uniform1f(this.nodeContainerRoofPassLoc, 0);
    gl.uniformMatrix4fv(this.nodeViewProjectionLoc, false, this.viewProjectionMatrix);
    gl.uniform1f(this.nodeTimeLoc, this.sceneTimeSec);
    const pulseTime = Math.floor((nowMs - this.startTimeMs) / JUNK_PULSE_INTERVAL_MS) *
      JUNK_PULSE_INTERVAL_MS / 1000;
    gl.uniform1f(this.nodeJunkPulseLoc, 0.5 + 0.5 * Math.sin(pulseTime * 3));
    gl.uniform1f(this.nodeDischargeLoc, dischargeAge);
    gl.uniform1f(this.nodeHighlightJunkLoc, this.highlightJunk ? 1 : 0);
    gl.uniform1f(
      this.nodeInsetLoc,
      1.25 * (this.pixelWidth / Math.max(1, this.canvas.clientWidth))
    );
    if (this.nodesDirty && this.instanceBuffer && this.nodeHeightBuffer) {
      gl.bindBuffer(gl.ARRAY_BUFFER, this.instanceBuffer);
      const data = this.instanceData;
      if (data) {
        const requiredBytes = data.byteLength;
        if (requiredBytes > this.instanceCapacityBytes) {
          while (this.instanceCapacityBytes < requiredBytes) {
            this.instanceCapacityBytes *= 2;
          }
          gl.bufferData(gl.ARRAY_BUFFER, this.instanceCapacityBytes, gl.DYNAMIC_DRAW);
        }
        if (requiredBytes > 0) {
          gl.bufferSubData(gl.ARRAY_BUFFER, 0, data);
        }
      }
      gl.bindBuffer(gl.ARRAY_BUFFER, this.nodeHeightBuffer);
      const heights = this.instanceHeights;
      if (heights) {
        const requiredBytes = heights.byteLength;
        if (requiredBytes > this.nodeHeightCapacityBytes) {
          while (this.nodeHeightCapacityBytes < requiredBytes) {
            this.nodeHeightCapacityBytes *= 2;
          }
          gl.bufferData(gl.ARRAY_BUFFER, this.nodeHeightCapacityBytes, gl.DYNAMIC_DRAW);
        }
        if (requiredBytes > 0) {
          gl.bufferSubData(gl.ARRAY_BUFFER, 0, heights);
        }
      }
      this.nodesDirty = false;
    }
    if (this.instanceCount > 0) {
      gl.uniform1f(this.nodeShadowPassLoc, 1);
      gl.depthMask(false);
      gl.drawArraysInstanced(gl.TRIANGLES, 0, 6, this.instanceCount);
      gl.depthMask(true);
      gl.uniform1f(this.nodeShadowPassLoc, 0);
    } else {
      gl.uniform1f(this.nodeShadowPassLoc, 0);
    }
    if (this.instanceCount > 0) {
      gl.uniform1f(this.nodeContainerRoofPassLoc, 0);
      gl.drawArraysInstanced(gl.TRIANGLES, 0, BOX_GEOMETRY.length / 6, this.instanceCount);
      gl.uniform1f(this.nodeContainerRoofPassLoc, 1);
      gl.depthMask(false);
      gl.drawArraysInstanced(gl.TRIANGLES, 0, BOX_GEOMETRY.length / 6, this.instanceCount);
      gl.depthMask(true);
      gl.uniform1f(this.nodeContainerRoofPassLoc, 0);
    }
    gl.bindVertexArray(null);
    const suppressLabels = dischargeAge >= 0 && dischargeAge < 0.6;
    if (this.overlayDirty || suppressLabels !== this.labelsSuppressed) {
      this.drawNodeLabels(suppressLabels);
      this.overlayDirty = false;
      this.labelsSuppressed = suppressLabels;
    }
    if (this.loadMessage !== null && this.hasFreshBuffer) {
      this.loadMessage = null;
      this.hasFreshBuffer = false;
      this.onLoadStateChange(null);
    }
    if (
      this.pendingDischargeBuffer &&
      this.dischargeStartSec >= 0 &&
      elapsedSec - this.dischargeStartSec >= 0.55
    ) {
      const pending = this.pendingDischargeBuffer;
      this.pendingDischargeBuffer = null;
      this.applyGpuNodeBuffer(wrapGpuNodeBuffer(pending.buffer), pending.metadata);
    }
    if (dischargeAge < 0) this.dischargeStartSec = -1;
    return moving ? "motion" : this.highlightJunk && this.visibleJunk ? "pulse" : "idle";
  }

  private hasVisibleJunk(): boolean {
    const data = this.instanceData;
    const heights = this.instanceHeights;
    if (!this.highlightJunk || !data || !heights) return false;
    const matrix = this.viewProjectionMatrix;
    // The orthographic matrix lets us test the extents of each junk node's box
    // against the clip rectangle, including the height of its extruded sides.
    for (let offset = 0; offset < data.length; offset += GPU_NODE_FLOATS) {
      if ((Math.trunc(data[offset + 6]) & 1) === 0) continue;
      const x = data[offset];
      const y = data[offset + 1];
      const z = hierarchyBase(data[offset + 4]) * this.extrusion;
      const w = data[offset + 2];
      const h = data[offset + 3];
      const height = heights[offset / GPU_NODE_FLOATS] * this.extrusion;
      const clipX = matrix[0] * x + matrix[4] * y + matrix[8] * z + matrix[12];
      const clipY = matrix[1] * x + matrix[5] * y + matrix[9] * z + matrix[13];
      const widthX = matrix[0] * w;
      const depthX = matrix[4] * h;
      const heightX = matrix[8] * height;
      const widthY = matrix[1] * w;
      const depthY = matrix[5] * h;
      const heightY = matrix[9] * height;
      if (clipX + Math.min(0, widthX) + Math.min(0, depthX) + Math.min(0, heightX) < 1 &&
          clipX + Math.max(0, widthX) + Math.max(0, depthX) + Math.max(0, heightX) > -1 &&
          clipY + Math.min(0, widthY) + Math.min(0, depthY) + Math.min(0, heightY) < 1 &&
          clipY + Math.max(0, widthY) + Math.max(0, depthY) + Math.max(0, heightY) > -1) {
        return true;
      }
    }
    return false;
  }

  /** Opacity of the storage blueprint; it fades out as the camera dives into the die. */
  private getStorageBoardStrength(): number {
    if (this.storageStyle === 0) {
      return 0;
    }
    const worldWidth = storageBoardFrame(this.storageStyle).worldWidth;
    const boardFitZoom = Math.max(
      0.05,
      Math.min(
        this.pixelWidth / Math.max(1, this.pixelHeight) / worldWidth,
        1 / 0.98
      )
    );
    const fadePosition = Math.max(
      0,
      Math.min(1, (this.zoom - boardFitZoom) / (boardFitZoom * 0.3))
    );
    const smoothFade = fadePosition * fadePosition * (3 - 2 * fadePosition);
    return (1 - smoothFade) * 0.95;
  }

  /**
   * Places the drive plate above the framed hardware: centred on the drive when its
   * blueprint is on screen, and above the die package when the plate has faded away.
   */
  private drawDrivePlate(dpr: number): void {
    if (!this.driveTitle || this.pixelWidth === 0 || this.pixelHeight === 0) {
      return;
    }
    const frame = this.storageStyle === 0 ? null : storageBoardFrame(this.storageStyle);
    const boardStrength = frame ? Math.min(1, this.getStorageBoardStrength() / 0.95) : 0;
    const centerX = frame ? 0.5 + (frame.centerX - 0.5) * boardStrength : 0.5;
    // World Y grows downwards for both the die and the plate, so world 0 is the
    // top edge of the treemap and the plate top edge is its own design origin.
    const packageTopY = 0;
    const plateTopY = frame ? frame.topY : packageTopY;
    const topY = packageTopY + (plateTopY - packageTopY) * boardStrength;
    const anchor = projectPoint(
      this.viewProjectionMatrix,
      centerX,
      topY,
      0,
      this.pixelWidth,
      this.pixelHeight
    );
    const frameTopCss = anchor.y / dpr;
    const labelHeightCss = DRIVE_LABEL_LINE_CSS * (this.driveDetails ? 2 : 1);
    const labelTopCss = frameTopCss - DRIVE_LABEL_GAP_CSS - labelHeightCss;
    const fade = Math.max(0, Math.min(1, (labelTopCss - 4) / 28));
    if (fade <= 0 || anchor.x < 24 * dpr || anchor.x > this.pixelWidth - 24 * dpr) {
      return;
    }
    const context = this.labelContext;
    context.save();
    context.globalAlpha = fade;
    context.textAlign = "center";
    context.textBaseline = "top";
    context.shadowColor = "rgba(0, 0, 0, 0.7)";
    context.shadowBlur = 6 * dpr;
    context.font = `600 ${14 * dpr}px "Cascadia Code", monospace`;
    context.fillStyle = "rgba(226, 240, 252, 0.94)";
    context.fillText(this.driveTitle, anchor.x, labelTopCss * dpr);
    if (this.driveDetails) {
      context.font = `500 ${12 * dpr}px "Cascadia Code", monospace`;
      context.fillStyle = "rgba(151, 181, 202, 0.72)";
      context.fillText(this.driveDetails, anchor.x, (labelTopCss + DRIVE_LABEL_LINE_CSS) * dpr);
    }
    context.restore();
  }

  private drawNodeLabels(suppressed: boolean): void {
    const context = this.labelContext;
    context.clearRect(0, 0, this.pixelWidth, this.pixelHeight);
    if (suppressed) return;
    const data = this.instanceData;
    if (!data || this.pixelWidth === 0 || this.pixelHeight === 0) {
      return;
    }
    const dpr = this.pixelWidth / Math.max(1, this.canvas.clientWidth);
    this.drawDrivePlate(dpr);

    const candidates: Array<{
      index: number;
      depth: number;
      left: number;
      top: number;
      width: number;
      height: number;
      corners: Array<{ x: number; y: number; depth: number }>;
    }> = [];
    for (let offset = 0; offset < data.length; offset += GPU_NODE_FLOATS) {
      const index = offset / GPU_NODE_FLOATS;
      const metadata = this.instanceNodeMetadata[index];
      if (!metadata) {
        continue;
      }
      const x = data[offset];
      const y = data[offset + 1];
      const sourceWidth = data[offset + 2];
      const sourceHeight = data[offset + 3];
      const inset = Math.min(
        (1.25 * dpr) / Math.max(this.pixelHeight * this.zoom, 1),
        Math.min(sourceWidth, sourceHeight) * 0.18
      );
      const right = x + sourceWidth - inset;
      const bottom = y + sourceHeight - inset;
      const depth = data[offset + 4];
      const roofZ =
        (hierarchyBase(depth) + extrusionHeight(metadata.sizeBytes)) * this.extrusion;
      const corners = [
        projectPoint(this.viewProjectionMatrix, x, y, roofZ, this.pixelWidth, this.pixelHeight),
        projectPoint(this.viewProjectionMatrix, right, y, roofZ, this.pixelWidth, this.pixelHeight),
        projectPoint(this.viewProjectionMatrix, right, bottom, roofZ, this.pixelWidth, this.pixelHeight),
        projectPoint(this.viewProjectionMatrix, x, bottom, roofZ, this.pixelWidth, this.pixelHeight),
      ];
      const width = Math.hypot(corners[1].x - corners[0].x, corners[1].y - corners[0].y);
      const height = Math.hypot(corners[3].x - corners[0].x, corners[3].y - corners[0].y);
      if (width < 96 * dpr || height < 36 * dpr) {
        continue;
      }
      const screenLeft = Math.min(...corners.map((corner) => corner.x));
      const screenTop = Math.min(...corners.map((corner) => corner.y));
      const rightEdge = Math.max(...corners.map((corner) => corner.x));
      const bottomEdge = Math.max(...corners.map((corner) => corner.y));
      if (
        rightEdge <= 0 ||
        bottomEdge <= 0 ||
        screenLeft >= this.pixelWidth ||
        screenTop >= this.pixelHeight
      ) {
        continue;
      }
      candidates.push({
        index,
        depth: corners.reduce((sum, corner) => sum + corner.depth, 0) / corners.length,
        left: screenLeft,
        top: screenTop,
        width,
        height,
        corners,
      });
    }
    candidates.sort((left, right) => left.depth - right.depth);

    const occupied: Array<{ left: number; top: number; right: number; bottom: number }> = [];
    context.textBaseline = "top";
    for (const candidate of candidates) {
      const x = candidate.left + 8 * dpr;
      const labelTop = candidate.top + 6 * dpr;
      const maxWidth = candidate.width - 16 * dpr;
      const bounds = { left: x, top: labelTop, right: x + maxWidth, bottom: labelTop + 30 * dpr };
      if (
        occupied.some(
          (other) =>
            bounds.left < other.right &&
            bounds.right > other.left &&
            bounds.top < other.bottom &&
            bounds.bottom > other.top
        )
      ) {
        continue;
      }
      const metadata = this.instanceNodeMetadata[candidate.index];
      if (!metadata) {
        continue;
      }
      const first = candidate.corners[0];
      const alongX = {
        x: (candidate.corners[1].x - first.x) / candidate.width,
        y: (candidate.corners[1].y - first.y) / candidate.width,
      };
      const alongY = {
        x: (candidate.corners[3].x - first.x) / candidate.height,
        y: (candidate.corners[3].y - first.y) / candidate.height,
      };
      context.save();
      context.globalAlpha = isWithinFocus(metadata.path, this.focusPath) ? 1 : 0.24;
      context.beginPath();
      context.moveTo(first.x, first.y);
      for (let corner = 1; corner < candidate.corners.length; corner += 1) {
        context.lineTo(candidate.corners[corner].x, candidate.corners[corner].y);
      }
      context.closePath();
      context.clip();
      context.setTransform(alongX.x, alongX.y, alongY.x, alongY.y, first.x, first.y);
      context.font = `600 ${11 * dpr}px "Segoe UI", sans-serif`;
      context.fillStyle = "rgba(241, 248, 255, 0.96)";
      context.shadowColor = "rgba(0, 0, 0, 0.82)";
      context.shadowBlur = 3 * dpr;
      let shortenedName = metadata.name;
      while (shortenedName.length > 1 && context.measureText(shortenedName).width > maxWidth) {
        shortenedName = `${shortenedName.slice(0, -2)}…`;
      }
      context.fillText(shortenedName, 8 * dpr, 6 * dpr, maxWidth);
      context.font = `500 ${10 * dpr}px "Cascadia Code", monospace`;
      context.fillStyle = "rgba(207, 226, 242, 0.92)";
      context.fillText(formatLabelBytes(metadata.sizeBytes), 8 * dpr, 21 * dpr, maxWidth);
      context.restore();
      occupied.push(bounds);
    }
  }
}
