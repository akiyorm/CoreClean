import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { version as appVersion } from "../package.json";
import "./styles.css";
import { coalesceVolumeRequests } from "./volume_health_requests";
import { GpuNodeRect, SiliconGridRenderer } from "./renderer/silicon_grid";
import { GPU_DIFF_KIND_NAMES, categoryColorForName } from "./types/ipc";
import type { DriveDisplayInfo } from "./types/ipc";

interface DirectoryStat {
  path: string;
  size_bytes: number;
}

interface ScanSummary {
  volume: string;
  total_files: number;
  total_dirs: number;
  total_bytes: number;
  elapsed_ms: number;
  top_directories: DirectoryStat[];
}

interface RuleCleanSummary {
  rule_id: string;
  rule_name: string;
  category: string;
  matched_files: number;
  bytes_targeted: number;
  bytes_freed: number;
  skipped_locked: number;
  failed: number;
  blocked_safelist: number;
  identity_verified: number;
  identity_mismatches: number;
}

interface CleanCandidateItem {
  rule_id: string;
  rule_name: string;
  path: string;
  size_bytes: number;
  action: string;
  status: string;
}

interface CleanReport {
  dry_run: boolean;
  plan_token?: string | null;
  total_matched_files: number;
  total_bytes_targeted: number;
  total_bytes_freed: number;
  total_skipped_locked: number;
  total_failed: number;
  total_blocked_safelist: number;
  total_identity_verified: number;
  total_identity_mismatches: number;
  elapsed_ms: number;
  audit_log_path: string;
  rules: RuleCleanSummary[];
  issue_items: CleanCandidateItem[];
}

interface NodeInspection {
  path: string;
  size_bytes: number;
  category: string;
  junk: boolean;
  reclaimable: boolean;
  is_directory: boolean;
}

interface AuditHistoryEntry {
  id: number;
  timestamp_unix: number;
  dry_run: boolean;
  matched_files: number;
  bytes_targeted: number;
  bytes_freed: number;
  skipped_locked: number;
  failed: number;
  blocked_safelist: number;
  identity_verified: number;
  identity_mismatches: number;
  elapsed_ms: number;
  issue_count: number;
}

interface AuditIssueEntry {
  rule_id: string;
  path: string;
  action: string;
  status: string;
  size_bytes: number;
}

interface DiskTelemetry {
  volume: string;
  total_bytes: number;
  free_bytes: number;
  changed_items: number;
  io_active: boolean;
  journal_status: string;
}

interface SearchHit {
  nodeIndex: number;
  name: string;
  path: string;
  sizeBytes: number;
  categoryId: number;
  junk: boolean;
  reclaimable: boolean;
  isDirectory: boolean;
  parentNodeIndex: number;
}

interface SearchReport {
  query: string;
  filters: string[];
  totalMatches: number;
  returned: number;
  truncated: boolean;
  elapsedMs: number;
  hits: SearchHit[];
}

interface SearchFocusResult {
  nodeIndex: number;
  path: string;
  layoutRootId: number;
  layoutRevision: number;
}

interface VolumeHealth {
  volume: string;
  totalBytes: number;
  usedBytes: number;
  freeBytes: number;
  indexedBytes: number;
  overheadBytes: number;
  mftStatus: string;
  journalStatus: string;
  journalHealth: string;
  indexAgeSeconds: number;
  lastScanUnix: number;
  fillRateBytesPerDay: number;
  fillProjection: string;
  fillProjectionStatus: string;
  snapshotBasis: number;
}

interface IncrementalSyncReport {
  applied: boolean;
  volume: string;
  requiresFullRescan: boolean;
  reason: string;
  created: number;
  deleted: number;
  renamed: number;
  resized: number;
  updated: number;
  replayedRecords: number;
  totalFiles: number;
  totalDirs: number;
  totalBytes: number;
  nextUsn: number;
  layoutRevision: number;
  layoutChanged: boolean;
  returnedToRoot: boolean;
}

interface ScanDiffEntry {
  kind: string;
  kindId: number;
  nodeIndex: number;
  path: string;
  sizeBytes: number;
  deltaBytes: number;
}

interface ScanDiff {
  baselineTotalBytes: number;
  currentTotalBytes: number;
  netBytes: number;
  addedCount: number;
  removedCount: number;
  grownCount: number;
  shrunkCount: number;
  addedBytes: number;
  removedBytes: number;
  grownBytes: number;
  shrunkBytes: number;
  entries: ScanDiffEntry[];
  truncated: boolean;
  baselineCapturedUnix: number;
  comparedUnix: number;
}

interface SnapshotCapture {
  capturedUnix: number;
  totalBytes: number;
  nodeCount: number;
  volumeSerial: string;
}

interface DuplicateCandidateReport {
  minSizeBytes: number;
  filesConsidered: number;
  candidateFiles: number;
  candidateGroups: number;
  candidateBytes: number;
  redundantBytes: number;
  truncated: boolean;
  elapsedMs: number;
}

interface DuplicateFile {
  nodeIndex: number;
  path: string;
  sizeBytes: number;
}

interface DuplicateGroup {
  sha256: string;
  sizeBytes: number;
  copies: number;
  redundantBytes: number;
  files: DuplicateFile[];
}

interface DuplicateReport {
  minSizeBytes: number;
  candidateFiles: number;
  hashedFiles: number;
  hashedBytes: number;
  skippedUnreadable: number;
  duplicateGroups: number;
  duplicateFiles: number;
  redundantBytes: number;
  truncated: boolean;
  elapsedMs: number;
  groups: DuplicateGroup[];
}

interface CleanerRuleView {
  ruleId: string;
  name: string;
  category: string;
  group: string | null;
  description: string;
  cautionNote: string | null;
  cautionLevel: "info" | "warning" | null;
  detected: boolean;
  defaultEnabled: boolean;
  enabled: boolean;
  overridden: boolean;
  primaryTargetPath: string | null;
  additionalTargetCount: number;
  targets: string[];
  include: string[];
  exclude: string[];
  minSizeBytes: number | null;
  maxSizeBytes: number | null;
  minAgeDays: number | null;
}

interface RuleOverride {
  ruleId: string;
  enabled: boolean | null;
  include: string[];
  exclude: string[];
  minSizeBytes: number | null;
  maxSizeBytes: number | null;
  minAgeDays: number | null;
}

interface LayoutStatus {
  layoutRevision: number;
  totalNodes: number;
  emittedNodes: number;
  scratchBytes: number;
  scratchBudgetBytes: number;
  nodeBudget: number;
  labelBudgetBytes: number;
  simplified: boolean;
  flat: boolean;
}

const MEBIBYTE = 1024 * 1024;
const CLEANER_CATEGORY_ORDER = [
  "Windows System",
  "Windows Metro Cache",
  "Web Browser Cache",
  "Developer Tools & Runtimes",
  "Communication & Media",
  "Other Applications",
  "Drivers",
];
const SCAN_SUMMARY_TOAST_MS = 15_000;
const MAP_NOTIFICATION_TOAST_MS = 8_000;
const MAP_REFRESH_INTERVAL_MS = 180_000;
const LEFT_SIDEBAR_REVEAL_DELAY_MS = 90;
const LEFT_SIDEBAR_HIDE_DELAY_MS = 1_000;
const LEFT_SIDEBAR_HOVER_BUFFER_PX = 16;
const TOAST_FADE_MS = 340;
const CLEANER_TOOLTIP_SHOW_DELAY_MS = 250;
const CLEAN_PREVIEW_DETAILS_KEY = "coreclean.cleanPreviewDetails";

function compactCleanerPath(path: string, width: number, measure: CanvasRenderingContext2D): string {
  if (measure.measureText(path).width <= width) return path;
  const parts = path.split("\\");
  const leaf = parts.at(-1) ?? "";
  // A UNC share is the root. Add whole directories back as space allows.
  const rootParts = path.startsWith("\\\\") ? 4 : 1;
  const root = parts.slice(0, rootParts).join("\\");
  const compact = (prefix: number, suffix: number): string =>
    `${parts.slice(0, prefix).join("\\")}\\...\\${parts.slice(suffix).join("\\")}`;
  let suffix = parts.length - 1;
  if (suffix > rootParts && measure.measureText(compact(rootParts, suffix)).width <= width) {
    while (suffix > rootParts + 1 && measure.measureText(compact(rootParts, suffix - 1)).width <= width) {
      suffix -= 1;
    }
    let prefix = rootParts;
    while (prefix + 1 < suffix && measure.measureText(compact(prefix + 1, suffix)).width <= width) {
      prefix += 1;
    }
    return compact(prefix, suffix);
  }
  if (parts.length > rootParts && measure.measureText(`…\\${leaf}`).width <= width) return `…\\${leaf}`;

  // If the last component is too wide, keep its ending, including any extension or glob.
  const characters = Array.from(leaf);
  const tailPrefix = `${root}\\...\\…`;
  const prefixForTail = parts.length > rootParts && measure.measureText(tailPrefix + characters.slice(-4).join("")).width <= width
    ? tailPrefix : "…";
  if (measure.measureText(prefixForTail).width > width) return "";
  let start = 0;
  let end = characters.length;
  while (start < end) {
    const middle = Math.floor((start + end) / 2);
    if (measure.measureText(prefixForTail + characters.slice(middle).join("")).width <= width) end = middle;
    else start = middle + 1;
  }
  return prefixForTail + characters.slice(start).join("");
}

function cleanerCautionIcon(warning: boolean): SVGSVGElement {
  const svgNs = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNs, "svg");
  svg.setAttribute("width", "15");
  svg.setAttribute("height", "15");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.4");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  const shape = document.createElementNS(svgNs, "path");
  shape.setAttribute("d", warning
    ? "M7.1 2.5a1 1 0 0 1 1.8 0l5.5 9.7a1 1 0 0 1-.9 1.5h-11a1 1 0 0 1-.9-1.5z M8 6v3.2"
    : "M14.4 8a6.4 6.4 0 1 1-12.8 0 6.4 6.4 0 0 1 12.8 0Z M8 7.7v3.5");
  const dot = document.createElementNS(svgNs, "circle");
  dot.setAttribute("cx", "8");
  dot.setAttribute("cy", warning ? "11.4" : "5.1");
  dot.setAttribute("r", "0.85");
  dot.setAttribute("fill", "currentColor");
  dot.setAttribute("stroke", "none");
  svg.append(shape, dot);
  return svg;
}

function formatSignedBytes(bytes: number): string {
  return `${bytes >= 0 ? "+" : "-"}${formatBytesHuman(Math.abs(bytes))}`;
}

function diffLabel(diffKind: number, deltaBytes: number): string | null {
  if (diffKind <= 0 || diffKind >= GPU_DIFF_KIND_NAMES.length) {
    return null;
  }
  return `${GPU_DIFF_KIND_NAMES[diffKind]} ${formatSignedBytes(deltaBytes)}`;
}

function formatBytesHuman(bytes: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return idx === 0 ? `${bytes} B` : `${value.toFixed(2)} ${units[idx]}`;
}

const IMAGE_MEDIA_EXTENSIONS = new Set([
  "jpg", "jpeg", "heic", "svg", "webp", "heif", "avif", "bmp", "tiff", "tif",
  "dib", "exr", "hdr", "eps", "cr2", "nef", "arw", "dng", "tga", "png", "gif",
]);
const ADOBE_HOVER_LABELS: Record<string, { label: string; color: string }> = {
  psd: { label: "Photoshop Media", color: "#31c8d7" },
  psb: { label: "Photoshop Media", color: "#31c8d7" },
  ai: { label: "Illustrator Media", color: "#ff9a00" },
  aep: { label: "After Effects Media", color: "#9999ff" },
  aepx: { label: "After Effects Media", color: "#9999ff" },
  aet: { label: "After Effects Media", color: "#9999ff" },
  prproj: { label: "Premiere Pro Media", color: "#a78bfa" },
  mogrt: { label: "Premiere Pro Media", color: "#a78bfa" },
  prel: { label: "Premiere Pro Media", color: "#a78bfa" },
  sesx: { label: "Audition Media", color: "#18c8f5" },
  indd: { label: "InDesign Media", color: "#ff4a85" },
  idml: { label: "InDesign Media", color: "#ff4a85" },
  fla: { label: "Animate Media", color: "#ffb21c" },
  dn: { label: "Dimension Media", color: "#6685ff" },
  xd: { label: "Adobe XD Media", color: "#ff61f6" },
  lrcat: { label: "Lightroom Media", color: "#35c8d2" },
};

function hoverMediaPresentation(
  node: GpuNodeRect
): { label: string; color: string; large: boolean } | null {
  const name = node.name || node.path;
  const lowerName = name.toLowerCase();
  const extension = lowerName.split(".").at(-1) ?? "";
  if (node.criticalPackage) {
    return { label: "Critical Package", color: "#ff394f", large: false };
  }
  if (node.packageFile) {
    return { label: "Package", color: "#9db6c8", large: false };
  }
  const brand = ADOBE_HOVER_LABELS[extension];
  if (brand) {
    return { ...brand, large: node.largeMediaGlow };
  }
  if (extension === "exe" && node.category === "Media" && /setup|installer/.test(lowerName)) {
    return { label: "Setup Media", color: "#9db6c8", large: node.largeMediaGlow };
  }
  if (IMAGE_MEDIA_EXTENSIONS.has(extension)) {
    return { label: "Image Media", color: "#50c878", large: node.largeMediaGlow };
  }
  if (["rar", "zip", "7z"].includes(extension)) {
    return { label: "Archive", color: "#9db6c8", large: node.largeMediaGlow };
  }
  if (node.largeMediaGlow) {
    return { label: "Large Media", color: "#ffb314", large: false };
  }
  return null;
}

class HudController {
  private readonly statusTextEl: HTMLElement;
  private readonly statusDotEl: HTMLElement;
  private readonly volumeSelectEl: HTMLSelectElement;
  private readonly analyzeBtnEl: HTMLButtonElement;
  private readonly cleanBtnEl: HTMLButtonElement;
  private readonly drawerEl: HTMLElement;
  private readonly drawerMetricsEl: HTMLElement;
  private readonly drawerRulesEl: HTMLElement;
  private readonly closeDrawerBtnEl: HTMLButtonElement;
  private readonly settingsDrawerEl: HTMLElement;
  private readonly closeSettingsBtnEl: HTMLButtonElement;
  private readonly refreshPreviewBtnEl: HTMLButtonElement;
  private readonly executeCleanBtnEl: HTMLButtonElement;
  private readonly confirmCleanPanelEl: HTMLElement;
  private readonly confirmCleanSummaryEl: HTMLElement;
  private readonly confirmCleanBtnEl: HTMLButtonElement;
  private readonly cancelCleanBtnEl: HTMLButtonElement;
  private readonly resetCameraBtnEl: HTMLButtonElement;
  private readonly recenterBtnEl: HTMLButtonElement;
  private readonly viewToggleBtnEl: HTMLButtonElement;
  private readonly orbitHintEl: HTMLElement;
  private currentViewMode: "2d" | "3d" = "2d";
  private readonly breadcrumbEl: HTMLElement;
  private readonly upFolderBtnEl: HTMLButtonElement;
  private readonly highlightJunkBtnEl: HTMLButtonElement;
  private readonly reclaimableTotalEl: HTMLElement;
  private readonly selectedNodeCardEl: HTMLElement;
  private readonly selectedNodeTitleEl: HTMLElement;
  private readonly selectedNodePathEl: HTMLElement;
  private readonly selectedNodeDetailsEl: HTMLElement;
  private readonly openFolderBtnEl: HTMLButtonElement;
  private readonly openExplorerBtnEl: HTMLButtonElement;
  private readonly previewCleanBtnEl: HTMLButtonElement;
  private readonly auditListEl: HTMLElement;
  private readonly refreshAuditBtnEl: HTMLButtonElement;
  private readonly categoryButtons: HTMLButtonElement[];
  private readonly synthesisOverlayEl: HTMLElement;
  private readonly synthesisTextEl: HTMLElement;
  private readonly diskCapacityEl: HTMLElement;
  private readonly diskCapacityFillEl: HTMLElement;
  private readonly diskIoPulseEl: HTMLElement;
  private readonly scanToastEl: HTMLElement;
  private readonly scanToastTextEl: HTMLElement;
  private readonly mapToastEl: HTMLElement;
  private readonly mapToastTitleEl: HTMLElement;
  private readonly mapToastTextEl: HTMLElement;
  private readonly mapToastRefreshBtnEl: HTMLButtonElement;
  private readonly contextMenuEl: HTMLElement;
  private readonly contextMenuButtons: HTMLButtonElement[];
  private readonly auditPanelEl: HTMLDetailsElement;
  private readonly hoverCalloutEl: HTMLElement;
  private readonly hoverCalloutNameEl: HTMLElement;
  private readonly hoverCalloutCategoryEl: HTMLElement;
  private readonly hoverCalloutLargeEl: HTMLElement;
  private readonly hoverCalloutWin32El: HTMLElement;
  private readonly hoverCalloutCautionEl: HTMLElement;
  private readonly hoverCalloutSizeEl: HTMLElement;
  private readonly searchInputEl: HTMLInputElement;
  private readonly searchResultsEl: HTMLElement;
  private readonly searchSummaryEl: HTMLElement;
  private readonly scanDiffPanelEl: HTMLDetailsElement;
  private readonly scanDiffMetricsEl: HTMLElement;
  private readonly scanDiffListEl: HTMLElement;
  private readonly refreshDiffBtnEl: HTMLButtonElement;
  private readonly captureBaselineBtnEl: HTMLButtonElement;
  private readonly dupMinSizeEl: HTMLInputElement;
  private readonly dupMetricsEl: HTMLElement;
  private readonly dupListEl: HTMLElement;
  private readonly dupScanBtnEl: HTMLButtonElement;
  private readonly dupHashBtnEl: HTMLButtonElement;
  private readonly dupPanelEl: HTMLDetailsElement;
  private readonly groupsEl: HTMLElement;
  private readonly settingsSummaryLineEl: HTMLElement;
  private readonly scanRulesBtnEl: HTMLButtonElement;
  private readonly selectAllRulesBtnEl: HTMLButtonElement;
  private readonly cleanerSelectionEl: HTMLFieldSetElement;
  private readonly selectNoneRulesBtnEl: HTMLButtonElement;
  private readonly resetRulesBtnEl: HTMLButtonElement;
  private settingsRules: CleanerRuleView[] = [];
  private readonly showUninstalledAppsEl: HTMLInputElement;
  private readonly uninstalledAppsLabelEl: HTMLElement;
  private readonly cleanerRuleTooltipEl: HTMLElement;
  private cleanerTooltipAnchor: HTMLElement | null = null;
  private cleanerTooltipShowTimer = 0;
  private readonly cleanerPathMeasure = document.createElement("canvas").getContext("2d");
  private readonly cleanerPathObserver = new ResizeObserver((entries) => {
    const measure = this.cleanerPathMeasure;
    if (!measure) return;
    for (const { target, contentRect } of entries) {
      if (!(target instanceof HTMLElement) || !target.dataset.path || contentRect.width === 0) continue;
      const style = getComputedStyle(target);
      measure.font = `${style.fontSize} ${style.fontFamily}`;
      const displayPath = compactCleanerPath(target.dataset.path, contentRect.width, measure);
      target.textContent = displayPath;
      const pathButton = target.parentElement;
      if (!this.cleanerRuleTooltipEl.hidden && displayPath === target.dataset.path &&
          pathButton && this.cleanerTooltipAnchor === pathButton &&
          !pathButton.hasAttribute("data-has-additional-targets")) {
        this.hideCleanerTooltip();
      }
    }
  });
  private settingsScanStats = new Map<string, RuleCleanSummary>();
  private readonly collapsedCleanerGroups = new Set<string>();
  private readonly layoutStatusEl: HTMLElement;
  private readonly volumeHealthDialogEl: HTMLDialogElement;
  private readonly volumeHealthMetricsEl: HTMLElement;
  private readonly volumeHealthDetailEl: HTMLElement;
  private readonly volumeHealthRequest = coalesceVolumeRequests((volume) => {
    if (!this.isVolumeHealthVisible() || this.currentVolume().toUpperCase() !== volume) {
      return Promise.reject(new Error("Volume health request is no longer current."));
    }
    return invoke<VolumeHealth>("get_volume_health", { volume });
  });
  private currentHealthResponse: Promise<VolumeHealth> | null = null;
  private volumeHealthTimer: number | null = null;

  private searchFocusHandler: ((hit: SearchHit) => Promise<void>) | null = null;
  private searchDebounceId: number | null = null;
  private searchRequestToken = 0;
  private searchBusy = false;
  private pendingSearchQuery: string | null = null;
  private searchHits: SearchHit[] = [];
  private searchActiveIndex = -1;

  private mapUpdateHandler: ((discharge: boolean) => void) | null = null;
  private cameraResetHandler: (() => void) | null = null;
  private cameraRecenterHandler: (() => void) | null = null;
  private viewModeHandler: ((mode: "2d" | "3d") => void) | null = null;
  private rootPathHandler: ((path: string) => void) | null = null;
  private categoryVisibilityHandler: ((category: number, visible: boolean) => void) | null = null;
  private folderNavigationHandler: ((depth: number) => void) | null = null;
  private junkHighlightHandler: ((enabled: boolean) => void) | null = null;
  private scanStartHandler: (() => void) | null = null;
  private scanFailureHandler: (() => void) | null = null;
  private scanCompleteHandler: ((volume: string) => void) | null = null;
  private volumeChangeHandler: ((volume: string) => void) | null = null;
  private readonly volumeDeviceTypes = new Map<string, string>();
  private openFolderHandler: ((node: GpuNodeRect, path: string) => void) | null = null;
  private openExplorerHandler: ((nodeIndex: number) => Promise<void>) | null = null;
  private lastStatusText = "";
  private lastHealthy: boolean | null = null;
  private lastVolumesKey = "";
  private busy = false;
  private selectedInspection: NodeInspection | null = null;
  private selectedNode: GpuNodeRect | null = null;
  private currentPathDepth = 0;
  private lastDryRunReport: CleanReport | null = null;
  private lastDiskTelemetryKey = "";
  private pendingMapNotificationChanges = 0;
  private scanBaselineReady = false;
  private indexSelectionRevision = 0;
  private scanDiffBusy = false;
  private scanDiffPending = false;
  private fullRescanRequired = false;
  private scanToastTimerId: number | null = null;
  private mapToastTimerId: number | null = null;
  private mapRefreshTimerId: number | null = null;
  private contextMenuNode: GpuNodeRect | null = null;
  private hoverCalloutKey = "";
  private breadcrumbDrag: { pointerId: number; startX: number; scrollLeft: number } | null = null;
  private breadcrumbClickSuppressionUntil = 0;

  constructor() {
    const statusTextEl = document.getElementById("hud-status");
    const statusDotEl = document.getElementById("status-dot");
    const volumeSelectEl = document.getElementById("volume-select");
    const analyzeBtnEl = document.getElementById("btn-analyze");
    const cleanBtnEl = document.getElementById("btn-clean");
    const drawerEl = document.getElementById("clean-drawer");
    const drawerMetricsEl = document.getElementById("drawer-metrics");
    const drawerRulesEl = document.getElementById("drawer-rules");
    const closeDrawerBtnEl = document.getElementById("btn-drawer-close");
    const settingsDrawerEl = document.getElementById("settings-drawer");
    const closeSettingsBtnEl = document.getElementById("btn-settings-close");
    const showUninstalledAppsEl = document.getElementById("show-uninstalled-apps");
    const detailsCleanPreviewEl = document.getElementById("details-clean-preview");
    const uninstalledAppsLabelEl = document.getElementById("uninstalled-apps-label");
    const cleanerRuleTooltipEl = document.getElementById("cleaner-rule-tooltip");
    const refreshPreviewBtnEl = document.getElementById("btn-refresh-preview");
    const executeCleanBtnEl = document.getElementById("btn-execute-clean");
    const confirmCleanPanelEl = document.getElementById("confirm-clean-panel");
    const confirmCleanSummaryEl = document.getElementById("confirm-clean-summary");
    const confirmCleanBtnEl = document.getElementById("btn-confirm-clean");
    const cancelCleanBtnEl = document.getElementById("btn-cancel-clean");
    const resetCameraBtnEl = document.getElementById("btn-reset-camera");
    const recenterBtnEl = document.getElementById("btn-recenter");
    const viewToggleBtnEl = document.getElementById("btn-view-toggle");
    const orbitHintEl = document.getElementById("orbit-hint");
    const breadcrumbEl = document.getElementById("folder-breadcrumbs");
    const upFolderBtnEl = document.getElementById("btn-up-folder");
    const highlightJunkBtnEl = document.getElementById("btn-highlight-junk");
    const reclaimableTotalEl = document.getElementById("reclaimable-total");
    const selectedNodeCardEl = document.getElementById("selected-node-card");
    const selectedNodeTitleEl = document.getElementById("selected-node-title");
    const selectedNodePathEl = document.getElementById("selected-node-path");
    const selectedNodeDetailsEl = document.getElementById("selected-node-details");
    const openFolderBtnEl = document.getElementById("btn-open-folder");
    const openExplorerBtnEl = document.getElementById("btn-open-explorer");
    const previewCleanBtnEl = document.getElementById("btn-preview-clean");
    const auditListEl = document.getElementById("audit-history-list");
    const refreshAuditBtnEl = document.getElementById("btn-refresh-audit");
    const synthesisOverlayEl = document.getElementById("synthesis-overlay");
    const synthesisTextEl = document.getElementById("synthesis-message");
    const diskCapacityEl = document.getElementById("disk-capacity");
    const diskCapacityFillEl = document.getElementById("disk-capacity-fill");
    const diskIoPulseEl = document.getElementById("disk-io-pulse");
    const scanToastEl = document.getElementById("scan-summary-toast");
    const scanToastTextEl = document.getElementById("scan-summary-text");
    const mapToastEl = document.getElementById("map-outdated-toast");
    const mapToastTitleEl = document.getElementById("map-toast-title");
    const mapToastTextEl = document.getElementById("map-toast-text");
    const mapToastRefreshBtnEl = document.getElementById("btn-map-toast-refresh");
    const contextMenuEl = document.getElementById("node-context-menu");
    const auditPanelEl = document.getElementById("audit-history-panel");
    const hoverCalloutEl = document.getElementById("map-hover-callout");
    const hoverCalloutNameEl = document.getElementById("map-hover-name");
    const hoverCalloutCategoryEl = document.getElementById("map-hover-category");
    const hoverCalloutLargeEl = document.getElementById("map-hover-large");
    const hoverCalloutWin32El = document.getElementById("map-hover-win32");
    const hoverCalloutCautionEl = document.getElementById("map-hover-caution");
    const hoverCalloutSizeEl = document.getElementById("map-hover-size");
    const searchInputEl = document.getElementById("index-search-input");
    const searchResultsEl = document.getElementById("index-search-results");
    const searchSummaryEl = document.getElementById("index-search-summary");
    const scanDiffPanelEl = document.getElementById("scan-diff-panel");
    const scanDiffMetricsEl = document.getElementById("scan-diff-metrics");
    const scanDiffListEl = document.getElementById("scan-diff-list");
    const refreshDiffBtnEl = document.getElementById("btn-refresh-diff");
    const captureBaselineBtnEl = document.getElementById("btn-capture-baseline");
    const dupMinSizeEl = document.getElementById("dup-min-size");
    const dupMetricsEl = document.getElementById("dup-metrics");
    const dupListEl = document.getElementById("dup-list");
    const dupScanBtnEl = document.getElementById("btn-dup-scan");
    const dupHashBtnEl = document.getElementById("btn-dup-hash");
    const dupPanelEl = document.getElementById("duplicate-panel");
    const groupsEl = document.getElementById("cleaner-groups");
    const settingsSummaryLineEl = document.getElementById("settings-summary-line");
    const scanRulesBtnEl = document.getElementById("btn-scan-rules");
    const selectAllRulesBtnEl = document.getElementById("btn-select-all-rules");
    const cleanerSelectionEl = document.getElementById("cleaner-selection");
    const selectNoneRulesBtnEl = document.getElementById("btn-select-none-rules");
    const resetRulesBtnEl = document.getElementById("btn-reset-rules");
    const layoutStatusEl = document.getElementById("layout-status");
    const volumeHealthDialogEl = document.getElementById("volume-health-dialog");
    const volumeHealthBtn = document.getElementById("btn-volume-health");
    const closeVolumeHealthBtn = document.getElementById("btn-volume-health-close");
    const volumeHealthMetricsEl = document.getElementById("volume-health-metrics");
    const volumeHealthDetailEl = document.getElementById("volume-health-detail");
    const auditToggleBtn = document.getElementById("btn-audit-toggle");
    const minimizeWindowBtn = document.getElementById("btn-window-minimize");
    const maximizeWindowBtn = document.getElementById("btn-window-maximize");
    const closeWindowBtn = document.getElementById("btn-window-close");

    if (
      !statusTextEl ||
      !statusDotEl ||
      !(volumeSelectEl instanceof HTMLSelectElement) ||
      !(analyzeBtnEl instanceof HTMLButtonElement) ||
      !(cleanBtnEl instanceof HTMLButtonElement) ||
      !drawerEl ||
      !drawerMetricsEl ||
      !drawerRulesEl ||
      !(closeDrawerBtnEl instanceof HTMLButtonElement) ||
      !settingsDrawerEl ||
      !(closeSettingsBtnEl instanceof HTMLButtonElement) ||
      !(showUninstalledAppsEl instanceof HTMLInputElement) || !uninstalledAppsLabelEl || !cleanerRuleTooltipEl ||
      !(detailsCleanPreviewEl instanceof HTMLInputElement) ||
      !(refreshPreviewBtnEl instanceof HTMLButtonElement) ||
      !(executeCleanBtnEl instanceof HTMLButtonElement) ||
      !confirmCleanPanelEl ||
      !confirmCleanSummaryEl ||
      !(confirmCleanBtnEl instanceof HTMLButtonElement) ||
      !(cancelCleanBtnEl instanceof HTMLButtonElement) ||
      !(resetCameraBtnEl instanceof HTMLButtonElement) ||
      !(recenterBtnEl instanceof HTMLButtonElement) ||
      !(viewToggleBtnEl instanceof HTMLButtonElement) ||
      !orbitHintEl ||
      !breadcrumbEl ||
      !(upFolderBtnEl instanceof HTMLButtonElement) ||
      !(highlightJunkBtnEl instanceof HTMLButtonElement) ||
      !reclaimableTotalEl ||
      !selectedNodeCardEl ||
      !selectedNodeTitleEl ||
      !selectedNodePathEl ||
      !selectedNodeDetailsEl ||
      !(openFolderBtnEl instanceof HTMLButtonElement) ||
      !(openExplorerBtnEl instanceof HTMLButtonElement) ||
      !(previewCleanBtnEl instanceof HTMLButtonElement) ||
      !auditListEl ||
      !(refreshAuditBtnEl instanceof HTMLButtonElement) ||
      !synthesisOverlayEl ||
      !synthesisTextEl ||
      !diskCapacityEl ||
      !diskCapacityFillEl ||
      !diskIoPulseEl ||
      !scanToastEl ||
      !scanToastTextEl ||
      !mapToastEl ||
      !mapToastTitleEl ||
      !mapToastTextEl ||
      !(mapToastRefreshBtnEl instanceof HTMLButtonElement) ||
      !contextMenuEl ||
      !(auditPanelEl instanceof HTMLDetailsElement) ||
      !(auditToggleBtn instanceof HTMLButtonElement) ||
      !(minimizeWindowBtn instanceof HTMLButtonElement) ||
      !(maximizeWindowBtn instanceof HTMLButtonElement) ||
      !(closeWindowBtn instanceof HTMLButtonElement) ||
      !hoverCalloutEl ||
      !hoverCalloutNameEl ||
      !hoverCalloutCategoryEl ||
      !hoverCalloutLargeEl ||
      !hoverCalloutWin32El ||
      !hoverCalloutCautionEl ||
      !hoverCalloutSizeEl ||
      !(searchInputEl instanceof HTMLInputElement) ||
      !searchResultsEl ||
      !searchSummaryEl ||
      !(scanDiffPanelEl instanceof HTMLDetailsElement) ||
      !scanDiffMetricsEl ||
      !scanDiffListEl ||
      !(refreshDiffBtnEl instanceof HTMLButtonElement) ||
      !(captureBaselineBtnEl instanceof HTMLButtonElement) ||
      !(dupMinSizeEl instanceof HTMLInputElement) ||
      !dupMetricsEl ||
      !dupListEl ||
      !(dupScanBtnEl instanceof HTMLButtonElement) ||
      !(dupHashBtnEl instanceof HTMLButtonElement) ||
      !(dupPanelEl instanceof HTMLDetailsElement) ||
      !groupsEl ||
      !settingsSummaryLineEl ||
      !(scanRulesBtnEl instanceof HTMLButtonElement) ||
      !(selectAllRulesBtnEl instanceof HTMLButtonElement) ||
      !(cleanerSelectionEl instanceof HTMLFieldSetElement) ||
      !(selectNoneRulesBtnEl instanceof HTMLButtonElement) ||
      !(resetRulesBtnEl instanceof HTMLButtonElement) ||
      !layoutStatusEl ||
      !(volumeHealthDialogEl instanceof HTMLDialogElement) ||
      !(volumeHealthBtn instanceof HTMLButtonElement) ||
      !(closeVolumeHealthBtn instanceof HTMLButtonElement) ||
      !volumeHealthMetricsEl ||
      !volumeHealthDetailEl
    ) {
      throw new Error("Required HUD or Cleaner Drawer elements were not found in DOM.");
    }

    this.statusTextEl = statusTextEl;
    this.statusDotEl = statusDotEl;
    this.volumeSelectEl = volumeSelectEl;
    this.analyzeBtnEl = analyzeBtnEl;
    this.cleanBtnEl = cleanBtnEl;
    this.drawerEl = drawerEl;
    this.drawerMetricsEl = drawerMetricsEl;
    this.drawerRulesEl = drawerRulesEl;
    this.closeDrawerBtnEl = closeDrawerBtnEl;
    this.settingsDrawerEl = settingsDrawerEl;
    this.closeSettingsBtnEl = closeSettingsBtnEl;
    this.showUninstalledAppsEl = showUninstalledAppsEl;
    this.uninstalledAppsLabelEl = uninstalledAppsLabelEl;
    this.cleanerRuleTooltipEl = cleanerRuleTooltipEl;
    this.refreshPreviewBtnEl = refreshPreviewBtnEl;
    this.executeCleanBtnEl = executeCleanBtnEl;
    this.confirmCleanPanelEl = confirmCleanPanelEl;
    this.confirmCleanSummaryEl = confirmCleanSummaryEl;
    this.confirmCleanBtnEl = confirmCleanBtnEl;
    this.cancelCleanBtnEl = cancelCleanBtnEl;
    this.resetCameraBtnEl = resetCameraBtnEl;
    this.recenterBtnEl = recenterBtnEl;
    this.viewToggleBtnEl = viewToggleBtnEl;
    this.orbitHintEl = orbitHintEl;
    this.breadcrumbEl = breadcrumbEl;
    this.upFolderBtnEl = upFolderBtnEl;
    this.highlightJunkBtnEl = highlightJunkBtnEl;
    this.reclaimableTotalEl = reclaimableTotalEl;
    this.selectedNodeCardEl = selectedNodeCardEl;
    this.selectedNodeTitleEl = selectedNodeTitleEl;
    this.selectedNodePathEl = selectedNodePathEl;
    this.selectedNodeDetailsEl = selectedNodeDetailsEl;
    this.openFolderBtnEl = openFolderBtnEl;
    this.openExplorerBtnEl = openExplorerBtnEl;
    this.previewCleanBtnEl = previewCleanBtnEl;
    this.auditListEl = auditListEl;
    this.refreshAuditBtnEl = refreshAuditBtnEl;
    this.synthesisOverlayEl = synthesisOverlayEl;
    this.synthesisTextEl = synthesisTextEl;
    this.diskCapacityEl = diskCapacityEl;
    this.diskCapacityFillEl = diskCapacityFillEl;
    this.diskIoPulseEl = diskIoPulseEl;
    this.scanToastEl = scanToastEl;
    this.scanToastTextEl = scanToastTextEl;
    this.mapToastEl = mapToastEl;
    this.mapToastTitleEl = mapToastTitleEl;
    this.mapToastTextEl = mapToastTextEl;
    this.mapToastRefreshBtnEl = mapToastRefreshBtnEl;
    this.contextMenuEl = contextMenuEl;
    this.auditPanelEl = auditPanelEl;
    this.hoverCalloutEl = hoverCalloutEl;
    this.hoverCalloutNameEl = hoverCalloutNameEl;
    this.hoverCalloutCategoryEl = hoverCalloutCategoryEl;
    this.hoverCalloutLargeEl = hoverCalloutLargeEl;
    this.hoverCalloutWin32El = hoverCalloutWin32El;
    this.hoverCalloutCautionEl = hoverCalloutCautionEl;
    this.hoverCalloutSizeEl = hoverCalloutSizeEl;
    this.searchInputEl = searchInputEl;
    this.searchResultsEl = searchResultsEl;
    this.searchSummaryEl = searchSummaryEl;
    this.scanDiffPanelEl = scanDiffPanelEl;
    this.scanDiffMetricsEl = scanDiffMetricsEl;
    this.scanDiffListEl = scanDiffListEl;
    this.refreshDiffBtnEl = refreshDiffBtnEl;
    this.captureBaselineBtnEl = captureBaselineBtnEl;
    this.dupMinSizeEl = dupMinSizeEl;
    this.dupMetricsEl = dupMetricsEl;
    this.dupListEl = dupListEl;
    this.dupScanBtnEl = dupScanBtnEl;
    this.dupHashBtnEl = dupHashBtnEl;
    this.dupPanelEl = dupPanelEl;
    this.groupsEl = groupsEl;
    this.settingsSummaryLineEl = settingsSummaryLineEl;
    this.scanRulesBtnEl = scanRulesBtnEl;
    this.selectAllRulesBtnEl = selectAllRulesBtnEl;
    this.cleanerSelectionEl = cleanerSelectionEl;
    this.selectNoneRulesBtnEl = selectNoneRulesBtnEl;
    this.resetRulesBtnEl = resetRulesBtnEl;
    this.layoutStatusEl = layoutStatusEl;
    this.volumeHealthDialogEl = volumeHealthDialogEl;
    this.volumeHealthMetricsEl = volumeHealthMetricsEl;
    this.volumeHealthDetailEl = volumeHealthDetailEl;
    this.contextMenuButtons = Array.from(
      this.contextMenuEl.querySelectorAll<HTMLButtonElement>("[data-context-action]")
    );
    this.categoryButtons = Array.from(
      document.querySelectorAll<HTMLButtonElement>("[data-category]")
    );

    this.analyzeBtnEl.addEventListener("click", () => {
      void this.runVolumeScan();
    });
    this.volumeSelectEl.addEventListener("change", () => {
      this.volumeChangeHandler?.(this.volumeSelectEl.value);
    });
    this.mapToastRefreshBtnEl.addEventListener("click", () => {
      this.fadeOutToast(this.mapToastEl, "map");
      void this.runVolumeScan();
    });
    auditToggleBtn.addEventListener("click", () => {
      this.settingsDrawerEl.hidden = !this.settingsDrawerEl.hidden;
      if (!this.settingsDrawerEl.hidden) {
        this.drawerEl.hidden = true;
        void this.refreshCleanerRules();
      } else {
        this.hideCleanerTooltip();
      }
    });

    this.searchInputEl.addEventListener("input", () => this.scheduleSearch());
    this.searchInputEl.addEventListener("keydown", (event) => {
      if (event.key === "ArrowDown") {
        this.moveSearchSelection(1);
        event.preventDefault();
      } else if (event.key === "ArrowUp") {
        this.moveSearchSelection(-1);
        event.preventDefault();
      } else if (event.key === "Enter") {
        void this.activateSearchHit(this.searchActiveIndex >= 0 ? this.searchActiveIndex : 0);
        event.preventDefault();
      } else if (event.key === "Escape") {
        this.clearSearchResults();
        this.searchInputEl.blur();
        event.preventDefault();
      }
    });
    this.searchInputEl.addEventListener("focus", () => {
      if (this.searchHits.length > 0) {
        this.searchResultsEl.hidden = false;
      }
    });
    volumeHealthBtn.addEventListener("click", () => {
      this.volumeHealthMetricsEl.hidden = true;
      this.volumeHealthDetailEl.textContent = `Loading volume health for ${this.currentVolume()}…`;
      this.volumeHealthDialogEl.showModal();
      this.refreshVisibleVolumeHealth();
    });
    closeVolumeHealthBtn.addEventListener("click", () => this.closeVolumeHealth());
    this.volumeHealthDialogEl.addEventListener("cancel", (event) => {
      event.preventDefault();
      this.closeVolumeHealth();
    });
    document.addEventListener("visibilitychange", this.refreshVisibleVolumeHealth);
    this.refreshDiffBtnEl.addEventListener("click", () => {
      void this.refreshScanDiff();
    });
    this.captureBaselineBtnEl.addEventListener("click", () => {
      void this.captureBaseline();
    });
    this.scanDiffPanelEl.addEventListener("toggle", () => {
      if (this.scanDiffPanelEl.open) {
        void this.refreshScanDiff();
      }
    });
    this.dupPanelEl.addEventListener("toggle", () => {
      if (this.dupPanelEl.open) {
        void this.scanDuplicates();
      }
    });
    this.dupScanBtnEl.addEventListener("click", () => {
      void this.scanDuplicates();
    });
    this.dupHashBtnEl.addEventListener("click", () => {
      void this.hashDuplicates();
    });
    this.scanRulesBtnEl.addEventListener("click", () => {
      void this.scanSettingsRules();
    });
    this.selectAllRulesBtnEl.addEventListener("click", () => {
      void this.applyRuleEnabled(this.visibleCleanerRules(), true, "");
    });
    this.selectNoneRulesBtnEl.addEventListener("click", () => {
      void this.applyRuleEnabled(this.visibleCleanerRules(), false, "");
    });
    this.resetRulesBtnEl.addEventListener("click", () => {
      void this.resetRuleOverride(null);
    });
    this.showUninstalledAppsEl.addEventListener("change", () => this.renderCleanerRules(this.settingsRules));
    try {
      detailsCleanPreviewEl.checked = localStorage.getItem(CLEAN_PREVIEW_DETAILS_KEY) === "true";
    } catch {
      detailsCleanPreviewEl.checked = false;
    }
    this.drawerEl.toggleAttribute("data-show-details", detailsCleanPreviewEl.checked);
    detailsCleanPreviewEl.addEventListener("change", () => {
      const showDetails = detailsCleanPreviewEl.checked;
      this.drawerEl.toggleAttribute("data-show-details", showDetails);
      try {
        localStorage.setItem(CLEAN_PREVIEW_DETAILS_KEY, String(showDetails));
      } catch {
        // The setting still applies for this session if storage is unavailable.
      }
    });
    this.groupsEl.addEventListener("scroll", () => this.hideCleanerTooltip());
    this.settingsDrawerEl.addEventListener("scroll", () => this.hideCleanerTooltip());
    const windowHandle = getCurrentWindow();
    minimizeWindowBtn.addEventListener("click", () => {
      void windowHandle.minimize().catch((error: unknown) => {
        this.setStatus(`Could not minimize the window: ${String(error)}`, false);
      });
    });
    maximizeWindowBtn.addEventListener("click", () => {
      void windowHandle.toggleMaximize().catch((error: unknown) => {
        this.setStatus(`Could not maximize the window: ${String(error)}`, false);
      });
    });
    closeWindowBtn.addEventListener("click", () => {
      void windowHandle.close().catch((error: unknown) => {
        this.setStatus(`Could not close the window: ${String(error)}`, false);
      });
    });
    for (const button of this.contextMenuButtons) {
      button.addEventListener("click", () => {
        void this.invokeContextAction(button.dataset.contextAction ?? "");
      });
    }
    document.addEventListener("pointerdown", (event) => {
      const target = event.target as Node;
      if (!this.contextMenuEl.contains(target)) {
        this.closeContextMenu();
      }
      if (
        target !== this.searchInputEl &&
        !this.searchResultsEl.contains(target) &&
        !this.searchSummaryEl.contains(target)
      ) {
        this.closeSearchResults();
      }
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !this.volumeHealthDialogEl.open) {
        this.closeContextMenu();
        this.dismissSelectedNode();
      }
    });
    window.addEventListener("resize", () => {
      this.closeContextMenu();
      this.scrollBreadcrumbToEnd();
      this.positionCleanerTooltip();
    });
    this.breadcrumbEl.addEventListener(
      "wheel",
      (event) => {
        const horizontalDelta = Math.abs(event.deltaX) > Math.abs(event.deltaY)
          ? event.deltaX
          : event.deltaY;
        if (horizontalDelta !== 0) {
          this.breadcrumbEl.scrollLeft += horizontalDelta;
          event.preventDefault();
        }
      },
      { passive: false }
    );
    this.breadcrumbEl.addEventListener("pointerdown", (event: PointerEvent) => {
      if (
        event.button !== 0 ||
        (event.target instanceof Element && event.target.closest("button"))
      ) {
        return;
      }
      this.breadcrumbDrag = {
        pointerId: event.pointerId,
        startX: event.clientX,
        scrollLeft: this.breadcrumbEl.scrollLeft,
      };
      this.breadcrumbEl.setPointerCapture(event.pointerId);
      this.breadcrumbEl.classList.add("is-dragging");
    });
    this.breadcrumbEl.addEventListener("pointermove", (event: PointerEvent) => {
      if (this.breadcrumbDrag?.pointerId !== event.pointerId) {
        return;
      }
      const deltaX = event.clientX - this.breadcrumbDrag.startX;
      if (Math.abs(deltaX) > 4) {
        this.breadcrumbClickSuppressionUntil = performance.now() + 200;
        this.breadcrumbEl.scrollLeft = this.breadcrumbDrag.scrollLeft - deltaX;
      }
    });
    const finishBreadcrumbDrag = (event: PointerEvent): void => {
      if (this.breadcrumbDrag?.pointerId !== event.pointerId) {
        return;
      }
      if (this.breadcrumbEl.hasPointerCapture(event.pointerId)) {
        this.breadcrumbEl.releasePointerCapture(event.pointerId);
      }
      this.breadcrumbDrag = null;
      this.breadcrumbEl.classList.remove("is-dragging");
    };
    this.breadcrumbEl.addEventListener("pointerup", finishBreadcrumbDrag);
    this.breadcrumbEl.addEventListener("pointercancel", finishBreadcrumbDrag);

    this.cleanBtnEl.addEventListener("click", () => {
      void this.runPreviewClean();
    });

    this.refreshPreviewBtnEl.addEventListener("click", () => {
      void this.runPreviewClean();
    });

    this.executeCleanBtnEl.addEventListener("click", () => {
      this.showCleanConfirmation();
    });

    this.confirmCleanBtnEl.addEventListener("click", () => {
      this.confirmCleanPanelEl.hidden = true;
      void this.runExecuteClean();
    });

    this.cancelCleanBtnEl.addEventListener("click", () => {
      this.confirmCleanPanelEl.hidden = true;
    });

    this.resetCameraBtnEl.addEventListener("click", () => {
      this.cameraResetHandler?.();
    });
    this.recenterBtnEl.addEventListener("click", () => {
      this.cameraRecenterHandler?.();
    });
    this.viewToggleBtnEl.addEventListener("click", () => {
      this.requestViewMode(this.currentViewMode === "2d" ? "3d" : "2d");
    });

    this.upFolderBtnEl.addEventListener("click", () => {
      this.folderNavigationHandler?.(Math.max(0, this.currentPathDepth - 1));
    });
    this.highlightJunkBtnEl.addEventListener("click", () => {
      const enabled = this.highlightJunkBtnEl.getAttribute("aria-pressed") !== "true";
      this.highlightJunkBtnEl.setAttribute("aria-pressed", String(enabled));
      this.junkHighlightHandler?.(enabled);
    });
    this.openFolderBtnEl.addEventListener("click", () => {
      if (this.selectedNode && this.selectedInspection) {
        this.openFolderHandler?.(this.selectedNode, this.selectedInspection.path);
      }
    });
    this.openExplorerBtnEl.addEventListener("click", () => {
      const node = this.selectedNode;
      if (node) {
        void this.openExplorerHandler?.(node.nodeIndex);
      }
    });
    this.previewCleanBtnEl.addEventListener("click", () => {
      void this.runPreviewClean();
    });

    for (const button of this.categoryButtons) {
      const category = Number(button.dataset.category);
      button.addEventListener("click", () => {
        const visible = button.getAttribute("aria-pressed") !== "true";
        button.setAttribute("aria-pressed", String(visible));
        this.categoryVisibilityHandler?.(category, visible);
      });
    }

    this.auditPanelEl.addEventListener("toggle", () => {
      if (this.auditPanelEl.open) {
        void this.refreshAuditHistory();
      }
    });
    this.refreshAuditBtnEl.addEventListener("click", () => {
      void this.refreshAuditHistory();
    });

    this.closeDrawerBtnEl.addEventListener("click", () => {
      this.drawerEl.hidden = true;
    });
    this.closeSettingsBtnEl.addEventListener("click", () => {
      this.settingsDrawerEl.hidden = true;
      this.hideCleanerTooltip();
    });

    this.mapRefreshTimerId = window.setInterval(() => {
      this.showScheduledMapNotification();
    }, MAP_REFRESH_INTERVAL_MS);
  }

  public dispose(): void {
    this.clearVolumeHealthTimer();
    this.currentHealthResponse = null;
    document.removeEventListener("visibilitychange", this.refreshVisibleVolumeHealth);
    if (this.scanToastTimerId !== null) {
      window.clearTimeout(this.scanToastTimerId);
      this.scanToastTimerId = null;
    }
    if (this.mapToastTimerId !== null) {
      window.clearTimeout(this.mapToastTimerId);
      this.mapToastTimerId = null;
    }
    if (this.mapRefreshTimerId !== null) {
      window.clearInterval(this.mapRefreshTimerId);
      this.mapRefreshTimerId = null;
    }
  }

  public setStatus(text: string, healthy: boolean): void {
    if (this.lastStatusText !== text) {
      this.statusTextEl.textContent = text;
      this.statusTextEl.title = text;
      this.lastStatusText = text;
    }
    if (this.lastHealthy !== healthy) {
      this.statusDotEl.classList.toggle("status-ready", healthy);
      this.statusDotEl.classList.toggle("status-error", !healthy);
      this.lastHealthy = healthy;
    }
  }

  public setDieZoomState(zoomed: boolean): void {
    document.getElementById("app")?.classList.toggle("is-die-zoomed", zoomed);
  }

  public showScanSummary(summary: ScanSummary): void {
    this.scanToastTextEl.textContent =
      `Indexed ${summary.total_files.toLocaleString("en-US")} files ` +
      `(${formatBytesHuman(summary.total_bytes)}) in ` +
      `${summary.elapsed_ms.toLocaleString("en-US")} ms`;
this.showToast(this.scanToastEl, SCAN_SUMMARY_TOAST_MS, "scan");
    const mapLegend = document.querySelector<HTMLElement>(".map-legend");
    if (mapLegend) {
      mapLegend.style.opacity = "1";
      mapLegend.style.filter = "blur(0)";
      mapLegend.style.pointerEvents = "auto";
      window.setTimeout(() => {
        mapLegend.style.opacity = "0";
        mapLegend.style.filter = "blur(8px)";
        mapLegend.style.pointerEvents = "none";
      }, 6000);
    }
  }

  private showMapToast(title: string, text: string, allowRescan: boolean): void {
    this.mapToastTitleEl.textContent = title;
    this.mapToastTextEl.textContent = text;
    this.mapToastRefreshBtnEl.hidden = !allowRescan;
    this.showToast(this.mapToastEl, MAP_NOTIFICATION_TOAST_MS, "map");
  }

  private showToast(
    toast: HTMLElement,
    durationMs: number,
    kind: "scan" | "map"
  ): void {
    const previousTimer =
      kind === "scan" ? this.scanToastTimerId : this.mapToastTimerId;
    if (previousTimer !== null) {
      window.clearTimeout(previousTimer);
    }
    const wasVisible = !toast.hidden && toast.classList.contains("is-visible");
    toast.hidden = false;
    if (!wasVisible) {
      toast.classList.remove("is-visible");
      window.requestAnimationFrame(() => toast.classList.add("is-visible"));
    }
    const nextTimer = window.setTimeout(
      () => this.fadeOutToast(toast, kind),
      durationMs
    );
    if (kind === "scan") {
      this.scanToastTimerId = nextTimer;
    } else {
      this.mapToastTimerId = nextTimer;
    }
  }

  private fadeOutToast(toast: HTMLElement, kind: "scan" | "map"): void {
    const activeTimer =
      kind === "scan" ? this.scanToastTimerId : this.mapToastTimerId;
    if (activeTimer !== null) {
      window.clearTimeout(activeTimer);
    }
    if (kind === "scan") {
      this.scanToastTimerId = null;
    } else {
      this.mapToastTimerId = null;
    }
    toast.classList.remove("is-visible");
    window.setTimeout(() => {
      if (!toast.classList.contains("is-visible")) {
        toast.hidden = true;
      }
    }, TOAST_FADE_MS);
  }

  private dismissMapToast(): void {
    if (!this.mapToastEl.hidden) {
      this.fadeOutToast(this.mapToastEl, "map");
    }
  }

  private showScheduledMapNotification(): void {
    if (this.busy) {
      return;
    }
    if (this.fullRescanRequired) {
      this.showMapToast(
        "Full rescan required",
        "Incremental indexing is unavailable. Rescan the volume to refresh the live map.",
        true
      );
      return;
    }
    const changes = this.pendingMapNotificationChanges;
    if (!this.scanBaselineReady || changes === 0) {
      return;
    }

    this.pendingMapNotificationChanges = 0;
    this.showMapToast(
      "Map refreshed",
      `${changes.toLocaleString("en-US")} indexed changes were applied to the live map.`,
      false
    );
  }

  public setMapUpdateHandler(handler: (discharge: boolean) => void): void {
    this.mapUpdateHandler = handler;
  }

  public setScanStartHandler(handler: () => void): void {
    this.scanStartHandler = handler;
  }

  public setScanFailureHandler(handler: () => void): void {
    this.scanFailureHandler = handler;
  }

  public setScanCompleteHandler(handler: (volume: string) => void): void {
    this.scanCompleteHandler = handler;
  }

  public setVolumeChangeHandler(handler: (volume: string) => void): void {
    this.volumeChangeHandler = handler;
  }

  public setCameraResetHandler(handler: () => void): void {
    this.cameraResetHandler = handler;
  }

  public setCameraRecenterHandler(handler: () => void): void {
    this.cameraRecenterHandler = handler;
  }

  public setViewModeHandler(handler: (mode: "2d" | "3d") => void): void {
    this.viewModeHandler = handler;
  }

  public showHoverCallout(node: GpuNodeRect | null, clientX: number, clientY: number): void {
    if (!node) {
      this.hoverCalloutEl.hidden = true;
      this.hoverCalloutEl.setAttribute("aria-hidden", "true");
      this.hoverCalloutKey = "";
      return;
    }

    const key = `${node.nodeIndex}:${node.name}:${node.sizeBytes}:${node.category}:${node.largeMediaGlow}:${node.criticalPackage}:${node.packageFile}:${node.win32Protected}:${node.diffKind}:${node.deltaBytes}`;
    if (this.hoverCalloutKey !== key) {
      this.hoverCalloutNameEl.textContent = node.name || node.path;
      const mediaPresentation = node.win32Protected ? null : hoverMediaPresentation(node);
      this.hoverCalloutWin32El.hidden = !node.win32Protected;
      this.hoverCalloutWin32El.style.color = "#cbd0d5";
      this.hoverCalloutWin32El.style.borderColor = "#6b7178";
      this.hoverCalloutWin32El.style.backgroundColor = "#353a40";
      this.hoverCalloutCautionEl.hidden = !node.criticalPackage;
      this.hoverCalloutCategoryEl.textContent = mediaPresentation?.label ?? node.category;
      const isLocked = node.win32Protected;
      const categoryColor = isLocked ? "#565b62" : mediaPresentation?.color ?? categoryColorForName(node.category);
      this.hoverCalloutLargeEl.hidden = isLocked || !mediaPresentation?.large;
      this.hoverCalloutLargeEl.style.color = "#ffb314";
      this.hoverCalloutLargeEl.style.borderColor = "#ffb31466";
      this.hoverCalloutLargeEl.style.backgroundColor = "#ffb31422";
      this.hoverCalloutCategoryEl.style.color = categoryColor;
      this.hoverCalloutCategoryEl.style.borderColor = `${categoryColor}55`;
      this.hoverCalloutCategoryEl.style.backgroundColor = mediaPresentation
        ? `${categoryColor}22`
        : isLocked ? "#353a40" : "";
      this.hoverCalloutEl.style.borderColor = isLocked
        ? "#555b62"
        : mediaPresentation
        ? `${categoryColor}66`
        : "rgba(196, 226, 247, 0.22)";
      this.hoverCalloutEl.style.boxShadow = isLocked
        ? "0 10px 24px rgba(0, 0, 0, 0.46), 0 0 10px rgba(80, 86, 94, 0.18)"
        : mediaPresentation
        ? `0 10px 24px rgba(0, 0, 0, 0.46), 0 0 12px ${categoryColor}24, inset 0 1px 0 rgba(255, 255, 255, 0.06)`
        : "";
      const diffText = diffLabel(node.diffKind, node.deltaBytes);
      this.hoverCalloutSizeEl.textContent = diffText
        ? `${formatBytesHuman(node.sizeBytes)} · ${diffText}`
        : formatBytesHuman(node.sizeBytes);
      this.hoverCalloutKey = key;
    }
    this.hoverCalloutEl.hidden = false;
    this.hoverCalloutEl.setAttribute("aria-hidden", "false");
    const appBounds = document.getElementById("app")?.getBoundingClientRect();
    const bounds = appBounds ?? {
      left: 0,
      top: 0,
      right: window.innerWidth,
      bottom: window.innerHeight,
    };
    const card = this.hoverCalloutEl.getBoundingClientRect();
    const left = Math.max(bounds.left + 8, Math.min(clientX + 14, bounds.right - card.width - 8));
    const top = Math.max(bounds.top + 8, Math.min(clientY + 14, bounds.bottom - card.height - 8));
    this.hoverCalloutEl.style.left = `${left}px`;
    this.hoverCalloutEl.style.top = `${top}px`;
  }

  public updateViewMode(mode: "2d" | "3d"): void {
    const is3d = mode === "3d";
    this.currentViewMode = mode;
    const nextLabel = is3d ? "Switch to 2D view" : "Switch to 3D view";
    this.viewToggleBtnEl.setAttribute("aria-pressed", String(is3d));
    this.viewToggleBtnEl.setAttribute("aria-label", nextLabel);
    this.viewToggleBtnEl.title = nextLabel;
  }

  public setOrbitHint(active: boolean): void {
    this.orbitHintEl.hidden = !active;
    this.orbitHintEl.setAttribute("aria-hidden", String(!active));
  }

  private requestViewMode(mode: "2d" | "3d"): void {
    this.updateViewMode(mode);
    this.viewModeHandler?.(mode);
  }

  public setRootPathHandler(handler: (path: string) => void): void {
    this.rootPathHandler = handler;
  }

  public setCategoryVisibilityHandler(handler: (category: number, visible: boolean) => void): void {
    this.categoryVisibilityHandler = handler;
  }

  public setFolderNavigationHandler(handler: (depth: number) => void): void {
    this.folderNavigationHandler = handler;
  }

  public setJunkHighlightHandler(handler: (enabled: boolean) => void): void {
    this.junkHighlightHandler = handler;
  }

  public setNodeActionHandlers(
    openFolder: (node: GpuNodeRect, path: string) => void,
    openExplorer: (nodeIndex: number) => Promise<void>
  ): void {
    this.openFolderHandler = openFolder;
    this.openExplorerHandler = openExplorer;
  }

  public showContextMenu(node: GpuNodeRect | null, clientX: number, clientY: number): void {
    if (!node || node.isAggregate) {
      this.closeContextMenu();
      return;
    }
    this.contextMenuNode = node;
    const canOpenExplorer = Boolean(node.path);
    const canPreview = node.reclaimable;
    const isLocked = node.win32Protected;
    const lockNote = this.contextMenuEl.querySelector<HTMLElement>("[data-win32-lock-note]");
    if (lockNote) lockNote.hidden = !isLocked;
    const availability: Record<string, boolean> = {
      "open-explorer": canOpenExplorer,
      "copy-path": canOpenExplorer,
      "preview-clean": canPreview,
      inspect: true,
    };
    for (const button of this.contextMenuButtons) {
      button.disabled = isLocked || !availability[button.dataset.contextAction ?? ""];
    }

    this.contextMenuEl.hidden = false;
    const bounds = this.contextMenuEl.getBoundingClientRect();
    const margin = 8;
    const left = Math.max(margin, Math.min(clientX, window.innerWidth - bounds.width - margin));
    const top = Math.max(margin, Math.min(clientY, window.innerHeight - bounds.height - margin));
    this.contextMenuEl.style.left = `${left}px`;
    this.contextMenuEl.style.top = `${top}px`;
  }

  private closeContextMenu(): void {
    this.contextMenuEl.hidden = true;
    this.contextMenuNode = null;
  }

  private async invokeContextAction(action: string): Promise<void> {
    const node = this.contextMenuNode;
    this.closeContextMenu();
    if (!node) {
      return;
    }
    switch (action) {
      case "open-explorer":
        if (node.path && !node.win32Protected) {
          await this.openExplorerHandler?.(node.nodeIndex);
        }
        break;
      case "copy-path":
        if (node.win32Protected) break;
        try {
          await navigator.clipboard.writeText(node.path);
          this.setStatus("Copied the selected path to the clipboard.", true);
        } catch (error) {
          this.setStatus(`Could not copy the selected path: ${String(error)}`, false);
        }
        break;
      case "preview-clean":
        if (node.reclaimable) {
          await this.runPreviewClean();
        }
        break;
      case "inspect":
        this.inspectNode(node);
        break;
      default:
        this.setStatus(`Unknown context menu action: ${action}`, false);
    }
  }

  private scrollBreadcrumbToEnd(): void {
    this.breadcrumbEl.scrollTo({ left: this.breadcrumbEl.scrollWidth, behavior: "instant" });
  }

  public setBreadcrumb(path: string, depth: number): void {
    const rootLength = /^[A-Za-z]:\\/.test(path) ? 3 : path.indexOf("\\") >= 0 ? 0 : path.length;
    const parts = [
      { label: path.slice(0, rootLength) || path, index: 0 },
      ...path
        .slice(rootLength)
        .split("\\")
        .filter(Boolean)
        .map((label, index) => ({ label, index: index + 1 })),
    ];
    const shownParts =
      depth > 4 && parts.length > 5
        ? [
            parts[0],
            { label: "…", index: Math.max(1, depth - 3) },
            ...parts.slice(-3),
          ]
        : parts;
    const fragment = document.createDocumentFragment();
    shownParts.forEach((part, index) => {
      if (index > 0) {
        const separator = document.createElement("span");
        separator.className = "breadcrumb-separator";
        separator.textContent = "›";
        fragment.appendChild(separator);
      }
      const button = document.createElement("button");
      button.type = "button";
      button.className = "breadcrumb-button";
      button.textContent = part.label;
      button.title = index === 1 && part.label === "…" ? "Jump to an earlier folder" : part.label;
      if (part.index === depth) {
        button.setAttribute("aria-current", "location");
      }
      button.addEventListener("click", () => {
        if (performance.now() >= this.breadcrumbClickSuppressionUntil) {
          this.folderNavigationHandler?.(part.index);
        }
      });
      fragment.appendChild(button);
    });
    this.breadcrumbEl.replaceChildren(fragment);
    this.scrollBreadcrumbToEnd();
    this.breadcrumbEl.setAttribute("aria-label", `Current folder: ${path}`);
    this.currentPathDepth = depth;
    this.upFolderBtnEl.disabled = depth === 0;
  }

  public setReclaimableTotal(bytes: number | null): void {
    this.reclaimableTotalEl.textContent =
      bytes === null ? "Reclaimable: Run Preview" : `Reclaimable: ${formatBytesHuman(bytes)}`;
  }

  public setSynthesisState(message: string | null): void {
    if (message === null) {
      this.synthesisOverlayEl.hidden = true;
      document.getElementById("app")?.classList.remove("is-synthesizing");
      return;
    }
    this.synthesisTextEl.textContent = message;
    this.synthesisOverlayEl.hidden = false;
    document.getElementById("app")?.classList.add("is-synthesizing");
  }

  public updateDiskTelemetry(telemetry: DiskTelemetry): void {
    if (telemetry.volume.toUpperCase() !== this.currentVolume().toUpperCase()) {
      return;
    }
    const total = Math.max(0, telemetry.total_bytes);
    const free = Math.min(total, Math.max(0, telemetry.free_bytes));
    const used = Math.max(0, total - free);
    const usedPercent = total > 0 ? (used / total) * 100 : 0;
    const capacityText = `${telemetry.volume} · ${formatBytesHuman(used)} used · ${formatBytesHuman(free)} free`;
    const telemetryKey = [
      telemetry.volume,
      telemetry.total_bytes,
      telemetry.free_bytes,
      telemetry.journal_status,
    ].join("|");
    if (this.lastDiskTelemetryKey !== telemetryKey) {
      this.diskCapacityEl.textContent = capacityText;
      this.diskCapacityFillEl.style.width = `${usedPercent.toFixed(1)}%`;
      this.diskCapacityFillEl.setAttribute("aria-valuenow", usedPercent.toFixed(1));
      this.diskCapacityEl.title = telemetry.journal_status || "NTFS capacity is current.";
      this.lastDiskTelemetryKey = telemetryKey;
    }
    this.diskIoPulseEl.classList.toggle("is-active", telemetry.io_active);
  }

  /** Currently selected NTFS volume root. */
  public currentVolume(): string {
    return this.volumeSelectEl.value || "C:\\";
  }

  private isVolumeHealthVisible(): boolean {
    return this.volumeHealthDialogEl.open && !document.hidden;
  }

  private closeVolumeHealth(): void {
    this.clearVolumeHealthTimer();
    this.currentHealthResponse = null;
    this.volumeHealthDialogEl.close();
  }

  private clearVolumeHealthTimer(): void {
    if (this.volumeHealthTimer !== null) {
      window.clearTimeout(this.volumeHealthTimer);
      this.volumeHealthTimer = null;
    }
  }

  private readonly refreshVisibleVolumeHealth = (): void => {
    if (this.isVolumeHealthVisible()) {
      void this.refreshVolumeHealth();
    } else {
      this.clearVolumeHealthTimer();
    }
  };

  /** Reads capacity, USN status and the existing forecast samples for the selected volume. */
  public async refreshVolumeHealth(fresh = false): Promise<void> {
    if (!this.isVolumeHealthVisible() || !("__TAURI_INTERNALS__" in window)) return;
    this.clearVolumeHealthTimer();
    this.volumeHealthTimer = window.setTimeout(this.refreshVisibleVolumeHealth, 60_000);
    const volume = this.currentVolume();
    const request = this.volumeHealthRequest(volume, fresh);
    if (request === this.currentHealthResponse) return;
    this.currentHealthResponse = request;
    const isCurrent = (): boolean =>
      this.isVolumeHealthVisible() && this.currentHealthResponse === request && this.currentVolume() === volume;
    try {
      const health = await request;
      if (isCurrent()) this.renderVolumeHealth(health);
    } catch (error) {
      if (isCurrent()) {
        this.volumeHealthDetailEl.textContent = `Volume health unavailable: ${String(error)}`;
      }
    } finally {
      if (this.currentHealthResponse === request) this.currentHealthResponse = null;
    }
  }

  private renderVolumeHealth(health: VolumeHealth): void {
    const ageText =
      health.indexAgeSeconds >= 0
        ? `${(health.indexAgeSeconds / 3600).toFixed(1)} h`
        : "Not indexed";
    this.renderMetricCells(this.volumeHealthMetricsEl, [
      ["Volume", health.volume],
      [
        "Capacity",
        `${formatBytesHuman(health.usedBytes)} used / ${formatBytesHuman(health.totalBytes)}`,
      ],
      ["Free", formatBytesHuman(health.freeBytes)],
      ["System / Unindexed Overhead", formatBytesHuman(health.overheadBytes)],
      ["Indexed Bytes", formatBytesHuman(health.indexedBytes)],
      ["Index Age", ageText],
      ["Fill Projection", health.fillProjectionStatus],
      ["Snapshots", String(health.snapshotBasis)],
    ]);
    const lastScan =
      health.lastScanUnix > 0
        ? new Date(health.lastScanUnix * 1000).toLocaleString("en-US")
        : "never";
    this.volumeHealthDetailEl.textContent = [
      health.mftStatus,
      health.journalStatus,
      health.fillProjection,
      `Last scan: ${lastScan}.`,
    ].join("\n");
    this.volumeHealthMetricsEl.hidden = false;
  }

  public setScanBaselineReady(ready: boolean): void {
    this.indexSelectionRevision++;
    this.pendingMapNotificationChanges = 0;
    this.scanBaselineReady = ready;
    this.cleanBtnEl.hidden = !ready;
    this.fullRescanRequired = false;
    if (!ready) {
      this.dismissMapToast();
      this.lastDryRunReport = null;
      this.confirmCleanPanelEl.hidden = true;
      this.drawerEl.hidden = true;
    }
  }

  /** Closes the bottom-right Selected Node inspector card. */
  public dismissSelectedNode(): void {
    if (!this.selectedNodeCardEl.hidden) {
      this.inspectNode(null);
    }
  }

  public inspectNode(node: GpuNodeRect | null): NodeInspection | null {
    if (!node) {
      this.selectedInspection = null;
      this.selectedNode = null;
      this.selectedNodeCardEl.hidden = true;
      return null;
    }

    const inspection: NodeInspection = {
      path: node.path,
      size_bytes: node.sizeBytes,
      category: node.category,
      junk: node.junk,
      reclaimable: node.reclaimable,
      is_directory: node.isDirectory,
    };
    this.selectedNode = node;
    this.selectedInspection = inspection;
    this.renderSelectedNode(inspection, node);
    return inspection;
  }

  private renderSelectedNode(
    inspection: NodeInspection,
    node: GpuNodeRect
  ): void {
    this.selectedNodeTitleEl.textContent = "Selected node";
    this.selectedNodePathEl.textContent = inspection.path;
    const diffText = diffLabel(node.diffKind, node.deltaBytes);
    this.selectedNodeDetailsEl.textContent = [
      `Size: ${formatBytesHuman(inspection.size_bytes)}`,
      `Category: ${inspection.category}`,
      `Junk: ${inspection.junk ? "Yes" : "No"}`,
      `Reclaimable: ${inspection.reclaimable ? "Yes" : "No"}`,
      ...(diffText ? [`Snapshot: ${diffText}`] : []),
    ].join(" · ");
    this.openFolderBtnEl.disabled = !node.isDirectory;
    this.openExplorerBtnEl.disabled = node.win32Protected;
    this.selectedNodeCardEl.hidden = false;
  }

  private showCleanConfirmation(): void {
    if (this.busy) {
      return;
    }
    if (!this.lastDryRunReport || !this.lastDryRunReport.plan_token) {
      this.setStatus("Run a fresh Clean Preview before confirming cleanup.", false);
      return;
    }
    const files = this.lastDryRunReport.total_matched_files.toLocaleString("en-US");
    const reclaimable = formatBytesHuman(this.lastDryRunReport.total_bytes_targeted);
    this.confirmCleanSummaryEl.textContent =
      `This will attempt to remove ${files} files (${reclaimable}). ` +
      "Every target is re-verified against its scanned volume serial and NTFS file identity first; " +
      "any target whose identity changed is skipped and recorded. " +
      "Locked and process-guarded items will be skipped and recorded.";
    this.confirmCleanPanelEl.hidden = false;
  }

  private async refreshAuditHistory(): Promise<void> {
    if (!("__TAURI_INTERNALS__" in window)) {
      this.auditListEl.textContent = "Audit history is available in the CoreClean desktop app.";
      return;
    }
    this.refreshAuditBtnEl.disabled = true;
    try {
      const entries = await invoke<AuditHistoryEntry[]>("get_audit_history");
      const fragment = document.createDocumentFragment();
      if (entries.length === 0) {
        const empty = document.createElement("p");
        empty.className = "audit-empty";
        empty.textContent = "No cleaning runs have been recorded yet.";
        fragment.appendChild(empty);
      }
      for (const entry of entries) {
        const row = document.createElement("details");
        row.className = "audit-row";
        const mode = entry.dry_run ? "Clean Preview" : "Executed";
        const summary = document.createElement("span");
        summary.className = "audit-summary";
        summary.textContent =
          `${new Date(entry.timestamp_unix * 1000).toLocaleString("en-US")} · ${mode} · ` +
          `${entry.matched_files.toLocaleString("en-US")} files · ` +
          `${formatBytesHuman(entry.dry_run ? entry.bytes_targeted : entry.bytes_freed)}`;
        const summaryElement = document.createElement("summary");
        summaryElement.appendChild(summary);
        const outcome = document.createElement("span");
        outcome.className = "audit-outcome";
        outcome.textContent =
          `${entry.skipped_locked} locked/process guarded · ${entry.failed} failed · ` +
          `${entry.blocked_safelist} safelist blocked · ` +
          `${entry.identity_verified} identity verified · ${entry.identity_mismatches} identity rejected`;
        const issues = document.createElement("div");
        issues.className = "audit-issue-list";
        if (entry.issue_count > 0) {
          row.addEventListener("toggle", () => {
            if (!row.open || row.dataset.loaded === "true") {
              return;
            }
            row.dataset.loaded = "true";
            void invoke<AuditIssueEntry[]>("get_audit_issue_items", {
              auditId: entry.id,
            })
              .then((items) => {
                for (const item of items) {
                  const issue = document.createElement("div");
                  issue.className = "audit-issue";
                  issue.textContent =
                    `${item.status} · ${item.path} · ${formatBytesHuman(item.size_bytes)}`;
                  issues.appendChild(issue);
                }
              })
              .catch((err: unknown) => {
                issues.textContent = `Failed to read audit item details: ${String(err)}`;
              });
          });
        }
        row.append(summaryElement, outcome, issues);
        fragment.appendChild(row);
      }
      this.auditListEl.replaceChildren(fragment);
    } catch (err) {
      this.auditListEl.textContent = `Failed to read SQLite audit history: ${String(err)}`;
    } finally {
      this.refreshAuditBtnEl.disabled = false;
    }
  }

  public syncVolumes(volumes: string[]): void {
    if (volumes.length === 0) {
      return;
    }
    const key = volumes.join("|");
    if (key === this.lastVolumesKey) {
      return;
    }
    this.lastVolumesKey = key;

    const currentValue = this.volumeSelectEl.value;
    const fragment = document.createDocumentFragment();
    for (const vol of volumes) {
      const option = document.createElement("option");
      option.value = vol;
      option.textContent = `${vol} (${this.volumeDeviceTypes.get(vol.toLowerCase()) ?? "Drive"})`;
      if (vol === currentValue) {
        option.selected = true;
      }
      fragment.appendChild(option);
    }
    this.volumeSelectEl.replaceChildren(fragment);
    this.volumeChangeHandler?.(this.volumeSelectEl.value);
  }

  public setVolumeDeviceType(volume: string, driveType: string): void {
    const key = volume.toLowerCase();
    this.volumeDeviceTypes.set(key, driveType);
    const option = Array.from(this.volumeSelectEl.options).find(
      (candidate) => candidate.value.toLowerCase() === key
    );
    if (option) {
      option.textContent = `${volume} (${driveType})`;
    }
  }

  private setBusyState(isBusy: boolean): void {
    this.busy = isBusy;
    this.analyzeBtnEl.disabled = isBusy;
    this.cleanBtnEl.disabled = isBusy;
    this.volumeSelectEl.disabled = isBusy;
    this.refreshPreviewBtnEl.disabled = isBusy;
    this.executeCleanBtnEl.disabled = isBusy;
    this.confirmCleanBtnEl.disabled = isBusy;
  }

  public async runVolumeScan(): Promise<void> {
    if (this.busy) {
      return;
    }
    if (!("__TAURI_INTERNALS__" in window)) {
      this.setStatus("Tauri IPC unavailable in standalone browser mode", false);
      return;
    }

    const volume = this.volumeSelectEl.value || "C:\\";
    this.setScanBaselineReady(false);
    this.setBusyState(true);
    this.scanStartHandler?.();
    this.setStatus(`Scanning ${volume} via raw NTFS $MFT...`, true);

    try {
      const summary = await invoke<ScanSummary>("scan_volume", { volume });
      await startDiskMonitor(volume, this);
      this.setScanBaselineReady(this.currentVolume().toLowerCase() === volume.toLowerCase());
      this.rootPathHandler?.(summary.volume);
      this.scanCompleteHandler?.(summary.volume);
      this.setReclaimableTotal(null);
      this.clearSearchResults();
      this.refreshVisibleScanDiff();
      void this.refreshLayoutStatus();
      void this.refreshCleanerRules();
      this.mapUpdateHandler?.(false);
      this.showScanSummary(summary);
      this.setStatus(`Index ready · ${summary.volume}`, true);
      void this.refreshVolumeHealth(true);
      console.info(
        `[CoreClean v${appVersion}] ${summary.volume} Top Directories:`,
        summary.top_directories
      );
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      this.scanFailureHandler?.();
      this.setStatus(`MFT Scan Error: ${message}`, false);
    } finally {
      this.setBusyState(false);
    }
  }

  public async runPreviewClean(): Promise<void> {
    if (this.busy) {
      return;
    }
    if (!("__TAURI_INTERNALS__" in window)) {
      this.setStatus("Tauri IPC unavailable in standalone browser mode", false);
      return;
    }

    this.lastDryRunReport = null;
    this.setBusyState(true);
    this.setStatus("Preparing Clean Preview...", true);

    try {
      const report = await invoke<CleanReport>("preview_clean", {
        options: {
          rule_ids: [],
        },
      });
      await this.applyCleanReport(report, false);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      this.setStatus(`Cleaner Preview Error: ${message}`, false);
    } finally {
      this.setBusyState(false);
    }
  }

  public async runExecuteClean(): Promise<void> {
    if (this.busy) {
      return;
    }
    if (!("__TAURI_INTERNALS__" in window)) {
      this.setStatus("Tauri IPC unavailable in standalone browser mode", false);
      return;
    }
    const planToken = this.lastDryRunReport?.plan_token;
    if (!planToken) {
      this.setStatus("Run a fresh Clean Preview before confirming cleanup.", false);
      return;
    }

    this.lastDryRunReport = null;
    this.setBusyState(true);
    this.setStatus("Executing deterministic cleanup with safelist verification...", true);

    try {
      const report = await invoke<CleanReport>("execute_clean", {
        options: {
          plan_token: planToken,
          schedule_locked_on_reboot: false,
        },
      });
      await this.applyCleanReport(report, true);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      this.setStatus(`Cleaner Error: ${message}`, false);
    } finally {
      this.setBusyState(false);
    }
  }

  private async applyCleanReport(report: CleanReport, execute: boolean): Promise<void> {
    this.lastDryRunReport = report.dry_run && report.plan_token ? report : null;
    this.setReclaimableTotal(report.dry_run ? report.total_bytes_targeted : 0);
    this.mapUpdateHandler?.(execute && report.total_bytes_freed > 0);
    if (execute) {
      void startDiskMonitor(this.volumeSelectEl.value, this);
    }
    this.renderCleanReport(report);
    this.settingsDrawerEl.hidden = true;
    this.hideCleanerTooltip();
    this.drawerEl.hidden = false;
    this.confirmCleanPanelEl.hidden = true;
    this.refreshVisibleScanDiff();

    if (report.dry_run) {
      this.setStatus(
        `Clean Preview: ${report.total_matched_files.toLocaleString("en-US")} files (${formatBytesHuman(report.total_bytes_targeted)}) ready`,
        true
      );
    } else {
      this.setStatus(
        `Cleaned ${formatBytesHuman(report.total_bytes_freed)} (${report.total_skipped_locked} locked/process guarded, ` +
          `${report.total_failed} failed, ${report.total_identity_mismatches} identity rejected)`,
        true
      );
    }
    if (report.audit_log_path.startsWith("audit_log_skipped")) {
      this.setStatus(
        `Cleaner finished, but SQLite audit logging failed: ${report.audit_log_path}`,
        false
      );
    }
  }

  public setSearchFocusHandler(handler: (hit: SearchHit) => Promise<void>): void {
    this.searchFocusHandler = handler;
  }

  private scheduleSearch(): void {
    if (this.searchDebounceId !== null) {
      window.clearTimeout(this.searchDebounceId);
      this.searchDebounceId = null;
    }
    const query = this.searchInputEl.value.trim();
    if (query.length === 0) {
      this.clearSearchResults();
      return;
    }
    this.searchDebounceId = window.setTimeout(() => {
      this.searchDebounceId = null;
      void this.runSearch(query);
    }, 140);
  }

  private async runSearch(query: string): Promise<void> {
    if (!("__TAURI_INTERNALS__" in window)) {
      return;
    }
    const token = ++this.searchRequestToken;
    if (this.searchBusy) {
      this.pendingSearchQuery = query;
      return;
    }
    this.searchBusy = true;
    try {
      const report = await invoke<SearchReport>("search_volume_index", { query, limit: 40 });
      if (token !== this.searchRequestToken) {
        return;
      }
      this.renderSearchResults(report);
    } catch (error) {
      if (token !== this.searchRequestToken) {
        return;
      }
      this.clearSearchResults();
      this.setStatus(`Index search unavailable: ${String(error)}`, false);
    } finally {
      this.searchBusy = false;
      const nextQuery = this.pendingSearchQuery;
      this.pendingSearchQuery = null;
      if (nextQuery !== null) {
        void this.runSearch(nextQuery);
      }
    }
  }

  private renderSearchResults(report: SearchReport): void {
    this.searchHits = report.hits;
    this.searchActiveIndex = report.hits.length > 0 ? 0 : -1;
    const fragment = document.createDocumentFragment();
    if (report.hits.length === 0) {
      const empty = document.createElement("p");
      empty.className = "search-empty";
      empty.textContent = "No indexed entry matches this query.";
      fragment.appendChild(empty);
    }
    report.hits.forEach((hit, index) => {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "search-result";
      row.setAttribute("role", "option");
      row.setAttribute("aria-selected", String(index === this.searchActiveIndex));
      const name = document.createElement("span");
      name.className = "search-result-name";
      name.textContent = `${hit.isDirectory ? "▸ " : ""}${hit.name}`;
      const size = document.createElement("span");
      size.className = "search-result-size";
      size.textContent = formatBytesHuman(hit.sizeBytes);
      const path = document.createElement("span");
      path.className = "search-result-path";
      path.textContent = hit.path;
      row.append(name, size, path);
      row.addEventListener("click", () => {
        void this.activateSearchHit(index);
      });
      fragment.appendChild(row);
    });
    this.searchResultsEl.replaceChildren(fragment);
    this.searchResultsEl.hidden = false;
    this.searchSummaryEl.hidden = false;
    const filterText = report.filters.length > 0 ? ` · ${report.filters.join(" · ")}` : "";
    this.searchSummaryEl.textContent = report.truncated
      ? `${report.returned} of ${report.totalMatches.toLocaleString("en-US")} matches · ${report.elapsedMs} ms${filterText}`
      : `${report.totalMatches.toLocaleString("en-US")} matches · ${report.elapsedMs} ms${filterText}`;
  }

  private async activateSearchHit(index: number): Promise<void> {
    const hit = this.searchHits[index];
    if (!hit) {
      return;
    }
    this.closeSearchResults();
    this.searchInputEl.value = hit.name;
    await this.searchFocusHandler?.(hit);
  }

  private clearSearchResults(): void {
    this.searchRequestToken += 1;
    this.pendingSearchQuery = null;
    this.searchHits = [];
    this.searchActiveIndex = -1;
    this.searchResultsEl.hidden = true;
    this.searchResultsEl.replaceChildren();
    this.searchSummaryEl.hidden = true;
  }

  private closeSearchResults(): void {
    this.searchResultsEl.hidden = true;
    this.searchActiveIndex = -1;
  }

  private moveSearchSelection(delta: number): void {
    if (this.searchHits.length === 0) {
      return;
    }
    const count = this.searchHits.length;
    const next = ((this.searchActiveIndex + delta) % count + count) % count;
    this.searchActiveIndex = next;
    const rows = Array.from(this.searchResultsEl.querySelectorAll(".search-result"));
    rows.forEach((row, index) => {
      row.setAttribute("aria-selected", String(index === next));
    });
  }

  private refreshVisibleScanDiff(): void {
    if (this.scanDiffPanelEl.open && !this.drawerEl.hidden && this.drawerEl.hasAttribute("data-show-details")) {
      void this.refreshScanDiff();
    }
  }

  public async refreshScanDiff(): Promise<void> {
    if (!("__TAURI_INTERNALS__" in window)) {
      return;
    }
    if (this.scanDiffBusy) {
      this.scanDiffPending = true;
      return;
    }
    const selection = this.indexSelectionRevision;
    this.scanDiffBusy = true;
    this.refreshDiffBtnEl.disabled = true;
    try {
      const diff = await invoke<ScanDiff | null>("get_scan_diff");
      if (selection === this.indexSelectionRevision) {
        this.renderScanDiff(diff);
      }
    } catch (error) {
      if (selection !== this.indexSelectionRevision) {
        return;
      }
      const message = document.createElement("p");
      message.className = "diff-empty";
      message.textContent = `Scan comparison unavailable: ${String(error)}`;
      this.scanDiffMetricsEl.replaceChildren();
      this.scanDiffListEl.replaceChildren(message);
    } finally {
      this.scanDiffBusy = false;
      this.refreshDiffBtnEl.disabled = false;
      if (this.scanDiffPending) {
        this.scanDiffPending = false;
        this.refreshVisibleScanDiff();
      }
    }
  }

  private renderScanDiff(diff: ScanDiff | null): void {
    if (!diff) {
      this.scanDiffMetricsEl.replaceChildren();
      const empty = document.createElement("p");
      empty.className = "diff-empty";
      empty.textContent =
        "Scan the volume again, or capture a baseline, to compare two verified snapshots.";
      this.scanDiffListEl.replaceChildren(empty);
      return;
    }

    const cells: Array<[string, string]> = [
      [
        "Added / Removed",
        `${diff.addedCount.toLocaleString("en-US")} / ${diff.removedCount.toLocaleString("en-US")}`,
      ],
      [
        "Grown / Shrunk",
        `${diff.grownCount.toLocaleString("en-US")} / ${diff.shrunkCount.toLocaleString("en-US")}`,
      ],
      [
        "Added / Removed Size",
        `${formatBytesHuman(diff.addedBytes)} / ${formatBytesHuman(diff.removedBytes)}`,
      ],
      ["Net Change", formatSignedBytes(diff.netBytes)],
    ];
    const metricsFrag = document.createDocumentFragment();
    for (const [label, value] of cells) {
      const cell = document.createElement("div");
      cell.className = "metric-cell";
      const labelEl = document.createElement("span");
      labelEl.className = "metric-label";
      labelEl.textContent = label;
      const valueEl = document.createElement("span");
      valueEl.className = "metric-value";
      valueEl.textContent = value;
      cell.append(labelEl, valueEl);
      metricsFrag.appendChild(cell);
    }
    this.scanDiffMetricsEl.replaceChildren(metricsFrag);

    const listFrag = document.createDocumentFragment();
    if (diff.entries.length === 0) {
      const empty = document.createElement("p");
      empty.className = "diff-empty";
      empty.textContent = "No differences between the baseline snapshot and the current index.";
      listFrag.appendChild(empty);
    }
    for (const entry of diff.entries) {
      const row = document.createElement("div");
      row.className = "diff-row";
      const kind = document.createElement("span");
      kind.className = `diff-kind diff-kind-${entry.kind.toLowerCase()}`;
      kind.textContent = entry.kind;
      const path = document.createElement("span");
      path.className = "diff-path";
      path.textContent = entry.path;
      path.title = entry.path;
      const delta = document.createElement("span");
      delta.className = "diff-delta";
      delta.textContent = formatSignedBytes(entry.deltaBytes);
      row.append(kind, path, delta);
      listFrag.appendChild(row);
    }
    if (diff.truncated) {
      const more = document.createElement("p");
      more.className = "diff-empty";
      more.textContent = "Larger change sets are summarized by the counters above.";
      listFrag.appendChild(more);
    }
    this.scanDiffListEl.replaceChildren(listFrag);
  }

  private async captureBaseline(): Promise<void> {
    if (!("__TAURI_INTERNALS__" in window)) {
      return;
    }
    this.captureBaselineBtnEl.disabled = true;
    try {
      const capture = await invoke<SnapshotCapture>("capture_baseline_snapshot");
      this.setStatus(
        `Baseline captured (${capture.nodeCount.toLocaleString("en-US")} entries, ` +
          `${formatBytesHuman(capture.totalBytes)}, volume ${capture.volumeSerial}).`,
        true
      );
      await this.refreshScanDiff();
    } catch (error) {
      this.setStatus(`Could not capture a baseline snapshot: ${String(error)}`, false);
    } finally {
      this.captureBaselineBtnEl.disabled = false;
    }
  }

  public applyIncrementalReport(report: IncrementalSyncReport): void {
    if (!this.scanBaselineReady || report.volume.toUpperCase() !== this.currentVolume().toUpperCase()) {
      return;
    }
    if (report.requiresFullRescan) {
      this.scanBaselineReady = false;
      this.fullRescanRequired = true;
      this.dismissMapToast();
      this.setStatus(`Incremental update unavailable: ${report.reason} Run a full rescan.`, false);
      return;
    }
    if (!report.applied) {
      return;
    }
    const changed = report.created + report.deleted + report.renamed + report.resized + report.updated;
    if (changed > 0) {
      this.setStatus(
        `USN Journal: ${changed.toLocaleString("en-US")} index changes ` +
          `(${report.created} created, ${report.deleted} deleted, ${report.renamed} renamed, ` +
          `${report.resized} resized, ${report.updated} metadata updates)`,
        true
      );
    }
    if (report.returnedToRoot) {
      this.rootPathHandler?.(this.currentVolume());
    }
    if (report.layoutChanged) {
      this.pendingMapNotificationChanges += changed;
      this.mapUpdateHandler?.(false);
    }
    this.refreshVisibleScanDiff();
  }

  private renderMetricCells(container: HTMLElement, cells: Array<[string, string]>): void {
    const fragment = document.createDocumentFragment();
    for (const [label, value] of cells) {
      const cell = document.createElement("div");
      cell.className = "metric-cell";
      const labelEl = document.createElement("span");
      labelEl.className = "metric-label";
      labelEl.textContent = label;
      const valueEl = document.createElement("span");
      valueEl.className = "metric-value";
      valueEl.textContent = value;
      cell.append(labelEl, valueEl);
      fragment.appendChild(cell);
    }
    container.replaceChildren(fragment);
  }

  private duplicateMinSizeBytes(): number {
    const raw = Number(this.dupMinSizeEl.value);
    const megabytes = Number.isFinite(raw) && raw >= 1 ? Math.min(Math.floor(raw), 4096) : 1;
    return megabytes * MEBIBYTE;
  }

  public async scanDuplicates(): Promise<void> {
    if (!("__TAURI_INTERNALS__" in window)) {
      return;
    }
    this.dupScanBtnEl.disabled = true;
    try {
      const report = await invoke<DuplicateCandidateReport>("scan_duplicate_candidates", {
        minSizeBytes: this.duplicateMinSizeBytes(),
      });
      this.renderDuplicateCandidates(report);
    } catch (error) {
      this.renderMetricCells(this.dupMetricsEl, []);
      const message = document.createElement("p");
      message.className = "diff-empty";
      message.textContent = `Duplicate candidates unavailable: ${String(error)}`;
      this.dupListEl.replaceChildren(message);
    } finally {
      this.dupScanBtnEl.disabled = false;
    }
  }

  public async hashDuplicates(): Promise<void> {
    if (!("__TAURI_INTERNALS__" in window)) {
      return;
    }
    this.dupHashBtnEl.disabled = true;
    const previousLabel = this.dupHashBtnEl.textContent ?? "Hash & Report";
    this.dupHashBtnEl.textContent = "Hashing...";
    this.setStatus(
      "Hashing duplicate candidates — file contents are read only, nothing is deleted.",
      true
    );
    try {
      const report = await invoke<DuplicateReport>("hash_duplicate_files", {
        minSizeBytes: this.duplicateMinSizeBytes(),
      });
      this.renderDuplicateReport(report);
      this.setStatus(
        `Duplicate report ready: ${report.duplicateGroups.toLocaleString("en-US")} groups, ` +
          `${formatBytesHuman(report.redundantBytes)} redundant. Report only.`,
        true
      );
    } catch (error) {
      this.setStatus(`Duplicate hashing failed: ${String(error)}`, false);
    } finally {
      this.dupHashBtnEl.disabled = false;
      this.dupHashBtnEl.textContent = previousLabel;
    }
  }

  private renderDuplicateCandidates(report: DuplicateCandidateReport): void {
    this.renderMetricCells(this.dupMetricsEl, [
      ["Minimum Size", formatBytesHuman(report.minSizeBytes)],
      ["Files Considered", report.filesConsidered.toLocaleString("en-US")],
      ["Candidate Files", report.candidateFiles.toLocaleString("en-US")],
      ["Candidate Groups", report.candidateGroups.toLocaleString("en-US")],
      ["Candidate Bytes", formatBytesHuman(report.candidateBytes)],
      ["Redundant Upper Bound", formatBytesHuman(report.redundantBytes)],
      ["Narrowing Time", `${report.elapsedMs} ms`],
    ]);
    const note = document.createElement("p");
    note.className = "diff-empty";
    note.textContent =
      report.candidateGroups === 0
        ? "No size-and-attribute duplicate candidates at this minimum size."
        : `${report.candidateGroups.toLocaleString("en-US")} candidate groups found by size and attributes. ` +
          "Start hashing to confirm byte-identical files.";
    if (report.truncated) {
      note.textContent += " The candidate list reached its memory bound.";
    }
    this.dupListEl.replaceChildren(note);
  }

  private renderDuplicateReport(report: DuplicateReport): void {
    this.renderMetricCells(this.dupMetricsEl, [
      [
        "Hashed Files",
        `${report.hashedFiles.toLocaleString("en-US")} (${formatBytesHuman(report.hashedBytes)})`,
      ],
      ["Duplicate Groups", report.duplicateGroups.toLocaleString("en-US")],
      ["Duplicate Files", report.duplicateFiles.toLocaleString("en-US")],
      ["Redundant Size", formatBytesHuman(report.redundantBytes)],
      ["Unreadable Skipped", report.skippedUnreadable.toLocaleString("en-US")],
      ["Hashing Time", `${report.elapsedMs} ms`],
    ]);

    const fragment = document.createDocumentFragment();
    if (report.groups.length === 0) {
      const empty = document.createElement("p");
      empty.className = "diff-empty";
      empty.textContent = "Every hashed candidate is unique.";
      fragment.appendChild(empty);
    }
    for (const group of report.groups) {
      const card = document.createElement("div");
      card.className = "dup-group";
      const head = document.createElement("div");
      head.className = "dup-group-head";
      const title = document.createElement("span");
      title.className = "dup-group-title";
      title.textContent =
        `${group.copies} copies · ${formatBytesHuman(group.sizeBytes)} each · ` +
        `${formatBytesHuman(group.redundantBytes)} redundant`;
      const hash = document.createElement("span");
      hash.className = "dup-group-hash";
      hash.textContent = `${group.sha256.slice(0, 16)}…`;
      hash.title = group.sha256;
      head.append(title, hash);

      const files = document.createElement("div");
      files.className = "dup-group-files";
      for (const file of group.files) {
        const row = document.createElement("span");
        row.className = "dup-file-path";
        row.textContent = file.path;
        row.title = file.path;
        files.appendChild(row);
      }
      card.append(head, files);
      fragment.appendChild(card);
    }
    if (report.truncated) {
      const more = document.createElement("p");
      more.className = "diff-empty";
      more.textContent = "Hashing stopped at the configured file or byte limit; run again with a smaller scope.";
      fragment.appendChild(more);
    }
    this.dupListEl.replaceChildren(fragment);
  }

  public async refreshCleanerRules(): Promise<void> {
    if (!("__TAURI_INTERNALS__" in window)) {
      return;
    }
    try {
      const rules = await invoke<CleanerRuleView[]>("get_cleaner_rules");
      this.settingsScanStats.clear();
      this.renderCleanerRules(rules);
    } catch (error) {
      const message = document.createElement("p");
      message.className = "diff-empty";
      message.textContent = `Cleaner rules unavailable: ${String(error)}`;
      this.groupsEl.replaceChildren(message);
    }
  }

  private renderCleanerRules(rules: CleanerRuleView[]): void {
    this.hideCleanerTooltip();
    this.cleanerPathObserver.disconnect();
    this.settingsRules = rules;
    const hiddenApps = new Set(rules.filter((rule) => !rule.detected).map((rule) => rule.group ?? rule.category));
    const hiddenCount = this.showUninstalledAppsEl.checked ? 0 : hiddenApps.size;
    this.uninstalledAppsLabelEl.textContent = `Show uninstalled apps (${hiddenCount} hidden)`;
    const grouped = new Map<string, CleanerRuleView[]>();
    for (const rule of this.visibleCleanerRules()) {
      const bucket = grouped.get(rule.category);
      if (bucket) {
        bucket.push(rule);
      } else {
        grouped.set(rule.category, [rule]);
      }
    }
    const categories = [...grouped.keys()].sort((left, right) => {
      const leftIndex = CLEANER_CATEGORY_ORDER.indexOf(left);
      const rightIndex = CLEANER_CATEGORY_ORDER.indexOf(right);
      const leftRank = leftIndex < 0 ? CLEANER_CATEGORY_ORDER.length : leftIndex;
      const rightRank = rightIndex < 0 ? CLEANER_CATEGORY_ORDER.length : rightIndex;
      return leftRank - rightRank || left.localeCompare(right);
    });
    const fragment = document.createDocumentFragment();
    for (const category of categories) {
      fragment.appendChild(this.createCleanerGroup(category, grouped.get(category) ?? []));
    }
    this.groupsEl.replaceChildren(fragment);
    this.updateCleanerSummary();
  }

  private visibleCleanerRules(): CleanerRuleView[] {
    return this.showUninstalledAppsEl.checked ? this.settingsRules : this.settingsRules.filter((rule) => rule.detected);
  }

  private createCleanerGroup(category: string, rules: CleanerRuleView[]): HTMLElement {
    const ungrouped = rules.filter((rule) => !rule.group);
    const section = this.createCleanerBranch(
      category,
      ungrouped,
      rules,
      `category:${category}`,
      false
    );

    const groups = new Map<string, CleanerRuleView[]>();
    for (const rule of rules) {
      if (!rule.group) {
        continue;
      }
      const bucket = groups.get(rule.group);
      if (bucket) {
        bucket.push(rule);
      } else {
        groups.set(rule.group, [rule]);
      }
    }
    if (groups.size === 0) {
      return section;
    }

    const body = section.querySelector<HTMLElement>(".clean-group-body");
    if (!body) {
      return section;
    }
    for (const [group, groupRules] of groups) {
      const notInSystem = this.showUninstalledAppsEl.checked && groupRules.every((rule) => !rule.detected);
      body.appendChild(
        this.createCleanerBranch(group, groupRules, groupRules, `category:${category}:group:${group}`, true, notInSystem)
      );
    }
    return section;
  }

  private createCleanerBranch(
    title: string,
    childRules: CleanerRuleView[],
    scopeRules: CleanerRuleView[],
    collapseKey: string,
    nested: boolean,
    notInSystem = false
  ): HTMLElement {
    const section = document.createElement("section");
    section.className = nested ? "clean-group clean-group--sub" : "clean-group";
    const collapsed = this.collapsedCleanerGroups.has(collapseKey);
    section.dataset.collapsed = collapsed ? "true" : "false";

    const head = document.createElement("div");
    head.className = "clean-group-head";

    const toggle = document.createElement("button");
    toggle.type = "button";
    toggle.className = "clean-group-toggle";
    toggle.setAttribute("aria-expanded", collapsed ? "false" : "true");
    const chevron = document.createElement("span");
    chevron.className = "clean-chevron";
    chevron.setAttribute("aria-hidden", "true");
    const name = document.createElement("span");
    name.className = "clean-group-name";
    name.textContent = title;
    toggle.append(chevron, name);
    if (notInSystem) {
      const availability = document.createElement("span");
      availability.className = "clean-group-availability";
      availability.textContent = "(Not in system)";
      toggle.appendChild(availability);
    }
    toggle.addEventListener("click", () => {
      const nextCollapsed = section.dataset.collapsed !== "true";
      section.dataset.collapsed = nextCollapsed ? "true" : "false";
      toggle.setAttribute("aria-expanded", nextCollapsed ? "false" : "true");
      if (nextCollapsed) {
        this.collapsedCleanerGroups.add(collapseKey);
      } else {
        this.collapsedCleanerGroups.delete(collapseKey);
      }
    });

    const enable = document.createElement("input");
    enable.type = "checkbox";
    enable.className = "clean-check";
    enable.checked = scopeRules.every((rule) => rule.enabled);
    enable.indeterminate = !enable.checked && scopeRules.some((rule) => rule.enabled);
    enable.setAttribute("aria-label", `Enable every item in ${title}`);
    enable.addEventListener("change", () => {
      void this.applyRuleEnabled(scopeRules, enable.checked, title);
    });

    const stat = document.createElement("span");
    stat.className = "clean-group-stat";
    stat.textContent = this.cleanerGroupStat(scopeRules);

    head.append(toggle, enable, stat);

    const body = document.createElement("div");
    body.className = "clean-group-body";
    for (const rule of childRules) {
      body.appendChild(this.createCleanerItem(rule));
    }

    section.append(head, body);
    return section;
  }

  private createCleanerItem(rule: CleanerRuleView): HTMLElement {
    const row = document.createElement("div");
    row.className = "clean-item";
    const choice = document.createElement("label");
    choice.className = "clean-item-choice";
    if (!rule.enabled) {
      row.classList.add("is-off");
    }

    const enable = document.createElement("input");
    enable.type = "checkbox";
    enable.className = "clean-check";
    enable.checked = rule.enabled;
    enable.addEventListener("change", () => {
      void this.applyRuleEnabled([rule], enable.checked, "");
    });

    const name = document.createElement("span");
    name.className = "clean-item-name";
    name.textContent = rule.name;

    const stat = document.createElement("span");
    stat.className = "clean-item-stat";
    stat.textContent = this.cleanerItemStat(rule);

    choice.append(enable, name, stat);
    row.appendChild(choice);
    const path = document.createElement("button");
    path.type = "button";
    path.className = "clean-item-path";
    path.setAttribute("aria-label", `Target paths for ${rule.name}`);
    path.toggleAttribute("data-has-additional-targets", rule.additionalTargetCount > 0);
    const pathText = document.createElement("span");
    pathText.className = "clean-item-path-text";
    pathText.textContent = rule.primaryTargetPath ?? "No file path";
    path.appendChild(pathText);
    if (rule.primaryTargetPath) {
      pathText.dataset.path = rule.primaryTargetPath;
      this.cleanerPathObserver.observe(pathText);
      this.bindCleanerTooltip(path, rule.targets.join("\n"), () =>
        rule.additionalTargetCount > 0 || pathText.textContent !== rule.primaryTargetPath);
    } else {
      path.disabled = true;
    }
    if (rule.additionalTargetCount > 0) {
      const extra = document.createElement("span");
      extra.textContent = `+${rule.additionalTargetCount}`;
      path.appendChild(extra);
    }
    row.appendChild(path);

    const cautionSlot = document.createElement("span");
    cautionSlot.className = "clean-item-caution-slot";
    if (rule.cautionNote && rule.cautionLevel) {
      const warning = rule.cautionLevel === "warning";
      const info = document.createElement("button");
      info.type = "button";
      info.className = `clean-item-caution clean-item-caution--${rule.cautionLevel}`;
      info.setAttribute("aria-label", `${warning ? "Not recommended" : "Information"}: ${rule.name}`);
      info.appendChild(cleanerCautionIcon(warning));
      this.bindCleanerTooltip(info, warning ? `Not recommended by default. ${rule.cautionNote}` : rule.cautionNote);
      cautionSlot.appendChild(info);
    }
    row.appendChild(cautionSlot);
    return row;
  }

  private bindCleanerTooltip(anchor: HTMLButtonElement, text: string, shouldShowPaths?: () => boolean): void {
    const tooltip = this.cleanerRuleTooltipEl;
    const scheduleShow = (): void => {
      if (this.cleanerTooltipAnchor === anchor) return;
      this.hideCleanerTooltip();
      this.cleanerTooltipAnchor = anchor;
      this.cleanerTooltipShowTimer = window.setTimeout(() => {
        this.cleanerTooltipShowTimer = 0;
        if (shouldShowPaths && !shouldShowPaths()) {
          this.hideCleanerTooltip();
          return;
        }
        anchor.setAttribute("aria-describedby", tooltip.id);
        tooltip.textContent = text;
        tooltip.classList.toggle("cleaner-rule-tooltip--paths", Boolean(shouldShowPaths));
        this.positionCleanerTooltip();
        tooltip.scrollTop = 0;
      }, CLEANER_TOOLTIP_SHOW_DELAY_MS);
    };
    const hide = (): void => {
      if (this.cleanerTooltipAnchor === anchor) this.hideCleanerTooltip();
    };
    anchor.addEventListener("mouseenter", scheduleShow);
    anchor.addEventListener("focusin", scheduleShow);
    anchor.addEventListener("mouseleave", hide);
    anchor.addEventListener("focusout", hide);
    anchor.addEventListener("keydown", (event) => {
      if (this.cleanerTooltipAnchor !== anchor) return;
      if (event.key === "Escape") {
        event.stopPropagation();
        this.hideCleanerTooltip();
      } else if (shouldShowPaths && !tooltip.hidden && ["ArrowDown", "ArrowUp", "PageDown", "PageUp"].includes(event.key)) {
        event.preventDefault();
        const distance = event.key.startsWith("Page") ? tooltip.clientHeight : 24;
        tooltip.scrollTop += event.key.endsWith("Down") ? distance : -distance;
      }
    });
  }

  private hideCleanerTooltip(): void {
    window.clearTimeout(this.cleanerTooltipShowTimer);
    this.cleanerTooltipShowTimer = 0;
    this.cleanerTooltipAnchor?.removeAttribute("aria-describedby");
    this.cleanerTooltipAnchor = null;
    this.cleanerRuleTooltipEl.hidden = true;
  }

  private positionCleanerTooltip(): void {
    if (this.cleanerTooltipShowTimer !== 0) return;
    const anchor = this.cleanerTooltipAnchor;
    if (!anchor?.isConnected || this.settingsDrawerEl.hidden) {
      this.hideCleanerTooltip();
      return;
    }
    const button = anchor.getBoundingClientRect();
    const list = this.groupsEl.getBoundingClientRect();
    const modal = this.settingsDrawerEl.getBoundingClientRect();
    const left = Math.max(0, modal.left) + 8;
    const right = Math.min(window.innerWidth, modal.right) - 8;
    const top = Math.max(0, modal.top) + 8;
    const bottom = Math.min(window.innerHeight, modal.bottom) - 8;
    const tooltip = this.cleanerRuleTooltipEl;
    tooltip.hidden = button.bottom <= Math.max(top, list.top) || button.top >= Math.min(bottom, list.bottom);
    if (tooltip.hidden) return;
    tooltip.style.maxWidth = `${Math.min(320, right - left)}px`;
    tooltip.style.maxHeight = `${bottom - top}px`;
    const { width, height } = tooltip.getBoundingClientRect();
    const above = button.top - height - 6;
    tooltip.style.left = `${Math.max(left, Math.min(button.right - width, right - width))}px`;
    tooltip.style.top = `${above >= top ? above : Math.max(top, Math.min(button.bottom + 6, bottom - height))}px`;
  }

  private cleanerItemStat(rule: CleanerRuleView): string {
    const summary = this.settingsScanStats.get(rule.ruleId);
    if (!summary) {
      return "";
    }
    if (summary.matched_files === 0) {
      return "Clean";
    }
    return `${summary.matched_files.toLocaleString("en-US")} files · ${formatBytesHuman(summary.bytes_targeted)}`;
  }

  private cleanerGroupStat(rules: CleanerRuleView[]): string {
    const itemLabel = `${rules.length} item${rules.length === 1 ? "" : "s"}`;
    let files = 0;
    let bytes = 0;
    let scanned = false;
    for (const rule of rules) {
      const summary = this.settingsScanStats.get(rule.ruleId);
      if (!summary) {
        continue;
      }
      scanned = true;
      files += summary.matched_files;
      bytes += summary.bytes_targeted;
    }
    if (!scanned) {
      return itemLabel;
    }
    if (files === 0) {
      return `${itemLabel} · Clean`;
    }
    return `${itemLabel} · ${formatBytesHuman(bytes)} · ${files.toLocaleString("en-US")} files`;
  }

  private updateCleanerSummary(): void {
    const rules = this.visibleCleanerRules();
    const total = rules.length;
    const enabled = rules.filter((rule) => rule.enabled).length;
    let text = `${enabled} of ${total} items selected · changes are saved instantly.`;
    if (this.settingsScanStats.size > 0) {
      let files = 0;
      let bytes = 0;
      for (const rule of rules) {
        const summary = this.settingsScanStats.get(rule.ruleId);
        if (!summary) {
          continue;
        }
        files += summary.matched_files;
        bytes += summary.bytes_targeted;
      }
      text += ` ${files.toLocaleString("en-US")} files · ${formatBytesHuman(bytes)} reclaimable.`;
    }
    this.settingsSummaryLineEl.textContent = text;
  }

  private async applyRuleEnabled(
    rules: CleanerRuleView[],
    enabled: boolean,
    label: string
  ): Promise<void> {
    if (!("__TAURI_INTERNALS__" in window)) {
      return;
    }
    const pending = rules.filter((rule) => rule.enabled !== enabled);
    if (pending.length === 0) {
      return;
    }
    this.cleanerSelectionEl.disabled = true;
    try {
      // Sequential writes: every override shares one SQLite file, so parallel saves can collide.
      for (const rule of pending) {
        await this.saveRuleEnabled(rule, enabled);
        rule.enabled = enabled;
        rule.overridden = true;
      }
      const suffix = label ? ` in ${label}` : "";
      this.setStatus(
        `${enabled ? "Enabled" : "Ignored"} ${pending.length} item${pending.length === 1 ? "" : "s"}${suffix}.`,
        true
      );
    } catch (error) {
      this.setStatus(`Could not update the cleaner selection: ${String(error)}`, false);
    } finally {
      this.renderCleanerRules(this.settingsRules);
      this.cleanerSelectionEl.disabled = false;
    }
  }

  private async saveRuleEnabled(rule: CleanerRuleView, enabled: boolean): Promise<void> {
    const entry: RuleOverride = {
      ruleId: rule.ruleId,
      enabled,
      include: rule.include,
      exclude: rule.exclude,
      minSizeBytes: rule.minSizeBytes,
      maxSizeBytes: rule.maxSizeBytes,
      minAgeDays: rule.minAgeDays,
    };
    await invoke<RuleOverride>("save_cleaner_rule_override", { entry });
    this.lastDryRunReport = null;
    this.confirmCleanPanelEl.hidden = true;
  }

  private async scanSettingsRules(): Promise<void> {
    if (!("__TAURI_INTERNALS__" in window)) {
      return;
    }
    if (this.busy) {
      this.setStatus("Wait for the current task to finish before scanning.", false);
      return;
    }
    const selected = this.visibleCleanerRules().filter((rule) => rule.enabled).map((rule) => rule.ruleId);
    if (selected.length === 0) {
      this.setStatus("Select at least one item to scan.", false);
      return;
    }
    this.lastDryRunReport = null;
    this.confirmCleanPanelEl.hidden = true;
    this.setBusyState(true);
    this.setStatus("Scanning the selected cleaner locations for the Clean Preview...", true);
    try {
      const report = await invoke<CleanReport>("preview_clean", {
        options: {
          rule_ids: selected,
        },
      });
      this.settingsScanStats = new Map(report.rules.map((rule) => [rule.rule_id, rule]));
      this.renderCleanerRules(this.settingsRules);
      this.setStatus(
        `Scan: ${report.total_matched_files.toLocaleString("en-US")} files · ` +
          `${formatBytesHuman(report.total_bytes_targeted)} reclaimable.`,
        true
      );
    } catch (error) {
      this.setStatus(`Cleaner scan failed: ${String(error)}`, false);
    } finally {
      this.setBusyState(false);
    }
  }

  private async resetRuleOverride(ruleId: string | null): Promise<void> {
    if (!("__TAURI_INTERNALS__" in window)) {
      return;
    }
    this.cleanerSelectionEl.disabled = true;
    try {
      const removed = await invoke<number>("reset_cleaner_rule_override", { ruleId });
      this.lastDryRunReport = null;
      this.confirmCleanPanelEl.hidden = true;
      this.setStatus(
        removed > 0
          ? `Reset ${removed} rule override${removed === 1 ? "" : "s"}.`
          : "No rule override was stored.",
        true
      );
      await this.refreshCleanerRules();
    } catch (error) {
      this.setStatus(`Could not reset the rule override: ${String(error)}`, false);
    } finally {
      this.cleanerSelectionEl.disabled = false;
    }
  }

  public async refreshLayoutStatus(): Promise<void> {
    if (!("__TAURI_INTERNALS__" in window)) {
      return;
    }
    try {
      const status = await invoke<LayoutStatus>("get_layout_status");
      if (status.totalNodes === 0) {
        this.layoutStatusEl.hidden = true;
        return;
      }
      const scratchMb = (status.scratchBytes / MEBIBYTE).toFixed(1);
      const budgetMb = (status.scratchBudgetBytes / MEBIBYTE).toFixed(0);
      this.layoutStatusEl.hidden = false;
      this.layoutStatusEl.textContent = status.simplified
        ? `Layout: simplified · ${status.emittedNodes.toLocaleString("en-US")} blocks · ${scratchMb}/${budgetMb} MB scratch`
        : `Layout: ${status.emittedNodes.toLocaleString("en-US")} blocks · ${scratchMb}/${budgetMb} MB scratch`;
      this.layoutStatusEl.title =
        `Node budget ${status.nodeBudget.toLocaleString("en-US")}, ` +
        `label budget ${(status.labelBudgetBytes / MEBIBYTE).toFixed(0)} MB, ` +
        `revision ${status.layoutRevision}`;
    } catch {
      this.layoutStatusEl.hidden = true;
    }
  }

  private renderCleanReport(report: CleanReport): void {
    const metricsFrag = document.createDocumentFragment();
    const cells: Array<[label: string, value: string, detail?: true]> = [
      ["Matched Files", report.total_matched_files.toLocaleString("en-US")],
      [
        report.dry_run ? "Reclaimable" : "Freed Space",
        formatBytesHuman(
          report.dry_run ? report.total_bytes_targeted : report.total_bytes_freed
        ),
      ],
      ["Mode", report.dry_run ? "Clean Preview" : "Executed", true],
      [
        "Locked / Failed / Blocked",
        `${report.total_skipped_locked} / ${report.total_failed} / ${report.total_blocked_safelist}`,
        true,
      ],
      [
        "Identity Verified / Rejected",
        `${report.total_identity_verified.toLocaleString("en-US")} / ${report.total_identity_mismatches.toLocaleString("en-US")}`,
        true,
      ],
    ];

    for (const [label, val, detail] of cells) {
      const cell = document.createElement("div");
      cell.className = "metric-cell";
      cell.toggleAttribute("data-preview-detail", detail === true);
      const labelEl = document.createElement("span");
      labelEl.className = "metric-label";
      labelEl.textContent = label;
      const valEl = document.createElement("span");
      valEl.className = "metric-value";
      valEl.textContent = val;
      cell.append(labelEl, valEl);
      metricsFrag.appendChild(cell);
    }
    this.drawerMetricsEl.replaceChildren(metricsFrag);

    const rulesFrag = document.createDocumentFragment();
    for (const rule of report.rules) {
      const row = document.createElement("div");
      row.className = "rule-row";

      const info = document.createElement("div");
      info.className = "rule-info";

      const nameEl = document.createElement("span");
      nameEl.className = "rule-name";
      nameEl.textContent = `${rule.rule_name} (${rule.category})`;

      const metaEl = document.createElement("span");
      metaEl.className = "rule-meta";
      metaEl.textContent = `${rule.matched_files.toLocaleString("en-US")} ${rule.matched_files === 1 ? "file" : "files"}`;
      const detailEl = document.createElement("span");
      detailEl.className = "rule-meta";
      detailEl.setAttribute("data-preview-detail", "");
      detailEl.textContent =
        `${rule.skipped_locked} locked/process guarded · ` +
        `${rule.failed} failed · ${rule.blocked_safelist} safelist blocked · ` +
        `${rule.identity_verified} identity verified · ${rule.identity_mismatches} identity rejected`;

      info.append(nameEl, metaEl, detailEl);

      const sizeEl = document.createElement("span");
      sizeEl.className = "rule-size";
      const bytes = report.dry_run ? rule.bytes_targeted : rule.bytes_freed;
      sizeEl.textContent = formatBytesHuman(bytes);

      row.append(info, sizeEl);
      rulesFrag.appendChild(row);
    }
    if (report.issue_items.length > 0) {
      const heading = document.createElement("h3");
      heading.className = "issue-heading";
      heading.setAttribute("data-preview-detail", "");
      heading.textContent =
        "Locked, process-guarded, identity-rejected, and failed items";
      rulesFrag.appendChild(heading);
      for (const item of report.issue_items.slice(0, 40)) {
        const row = document.createElement("div");
        row.className = "issue-row";
        row.setAttribute("data-preview-detail", "");
        const path = document.createElement("span");
        path.className = "issue-path";
        path.textContent = item.path;
        const status = document.createElement("span");
        status.className = "issue-status";
        status.textContent = `${item.status} · ${formatBytesHuman(item.size_bytes)}`;
        row.append(path, status);
        rulesFrag.appendChild(row);
      }
      if (report.issue_items.length > 40) {
        const more = document.createElement("p");
        more.className = "issue-more";
        more.setAttribute("data-preview-detail", "");
        more.textContent =
          `${report.issue_items.length - 40} additional item details are preserved in SQLite audit history.`;
        rulesFrag.appendChild(more);
      }
    }
    this.drawerRulesEl.replaceChildren(rulesFrag);
    const auditPath = document.getElementById("drawer-audit-path");
    if (auditPath) {
      auditPath.textContent = `SQLite audit: ${report.audit_log_path}`;
    }
  }
}

async function hydrateVolumes(hud: HudController): Promise<void> {
  if (!("__TAURI_INTERNALS__" in window)) {
    return;
  }
  try {
    const volumes = await invoke<string[]>("get_ntfs_volumes");
    await Promise.all(
      volumes.map(async (volume) => {
        try {
          const info = await invoke<DriveDisplayInfo>("get_drive_display_info", { volume });
          hud.setVolumeDeviceType(volume, info.drive_type);
        } catch (error) {
          console.warn(`Failed to identify drive type for ${volume}:`, error);
          hud.setVolumeDeviceType(volume, "Drive");
        }
      })
    );
    hud.syncVolumes(volumes);
  } catch (err) {
    console.warn("Failed to enumerate NTFS volumes via IPC:", err);
  }
}

async function startDiskMonitor(volume: string, hud: HudController): Promise<void> {
  if (!("__TAURI_INTERNALS__" in window) || !volume) {
    return;
  }
  try {
    const telemetry = await invoke<DiskTelemetry>("start_disk_monitor", { volume });
    hud.updateDiskTelemetry(telemetry);
  } catch (error) {
    hud.setStatus(`Disk monitoring unavailable: ${String(error)}`, false);
  }
}

function bindLeftSidebar(sidebar: HTMLElement, titlebar: HTMLElement): () => void {
  const listeners = new AbortController();
  const { signal } = listeners;
  const capturedPointers = new Set<number>();
  let pointer: { x: number; y: number } | null = null;
  let revealTimer: number | undefined;
  let hideTimer: number | undefined;

  const clearRevealTimer = (): void => {
    if (revealTimer === undefined) return;
    window.clearTimeout(revealTimer);
    revealTimer = undefined;
  };

  const clearHideTimer = (): void => {
    if (hideTimer === undefined) return;
    window.clearTimeout(hideTimer);
    hideTimer = undefined;
  };

  const isPinnedOpen = (): boolean =>
    capturedPointers.size > 0 || sidebar.matches(":focus-within");

  const pointerIsInHoverArea = (): boolean => {
    if (!pointer) return false;
    const bounds = sidebar.getBoundingClientRect();
    const buffer = LEFT_SIDEBAR_HOVER_BUFFER_PX;
    return pointer.x >= bounds.left - buffer && pointer.x <= bounds.right + buffer &&
      pointer.y >= Math.max(titlebar.getBoundingClientRect().bottom, bounds.top - buffer) &&
      pointer.y <= bounds.bottom + buffer;
  };

  const updateVisibility = (): void => {
    if (signal.aborted) return;
    if (isPinnedOpen()) {
      clearHideTimer();
      clearRevealTimer();
      sidebar.classList.add("is-revealed");
      return;
    }
    const isRevealed = sidebar.classList.contains("is-revealed");
    if (pointerIsInHoverArea()) {
      clearHideTimer();
      if (!isRevealed && revealTimer === undefined) {
        revealTimer = window.setTimeout(() => {
          revealTimer = undefined;
          if (pointerIsInHoverArea()) sidebar.classList.add("is-revealed");
        }, LEFT_SIDEBAR_REVEAL_DELAY_MS);
      }
      return;
    }
    clearRevealTimer();
    if (hideTimer === undefined && isRevealed) {
      hideTimer = window.setTimeout(() => {
        hideTimer = undefined;
        if (!isPinnedOpen() && !pointerIsInHoverArea()) sidebar.classList.remove("is-revealed");
      }, LEFT_SIDEBAR_HIDE_DELAY_MS);
    }
  };

  const updatePosition = (): void => {
    sidebar.style.setProperty("--side-rail-top", `${Math.ceil(titlebar.getBoundingClientRect().bottom) + 6}px`);
    updateVisibility();
  };
  const headerObserver = new ResizeObserver(updatePosition);
  headerObserver.observe(titlebar);
  updatePosition();

  const leaveWorkspace = (): void => {
    pointer = null;
    updateVisibility();
  };
  document.addEventListener("pointermove", (event) => {
    if (event.pointerType === "touch") return;
    pointer = { x: event.clientX, y: event.clientY };
    updateVisibility();
  }, { capture: true, passive: true, signal });
  document.documentElement.addEventListener("pointerleave", leaveWorkspace, { signal });
  window.addEventListener("blur", leaveWorkspace, { signal });
  window.addEventListener("resize", updatePosition, { signal });
  sidebar.addEventListener("focusin", updateVisibility, { signal });
  sidebar.addEventListener("focusout", () => queueMicrotask(updateVisibility), { signal });
  sidebar.addEventListener("gotpointercapture", (event) => {
    capturedPointers.add(event.pointerId);
    updateVisibility();
  }, { capture: true, signal });
  sidebar.addEventListener("lostpointercapture", (event) => {
    capturedPointers.delete(event.pointerId);
    updateVisibility();
  }, { capture: true, signal });

  return () => {
    listeners.abort();
    headerObserver.disconnect();
    clearRevealTimer();
    clearHideTimer();
  };
}

function bootstrap(): void {
  const versionBadge = document.getElementById("version-badge");
  if (versionBadge) versionBadge.textContent = `Version ${appVersion}`;
  document.title = `CoreClean v${appVersion}`;
  document.addEventListener("contextmenu", (event) => {
    event.preventDefault();
  });
  const canvas = document.getElementById("silicon-canvas");
  const labelCanvas = document.getElementById("labels-canvas");
  if (!(canvas instanceof HTMLCanvasElement) || !(labelCanvas instanceof HTMLCanvasElement)) {
    throw new Error("Silicon viewport or text overlay canvas was not found.");
  }

  const sidebar = document.getElementById("side-rail");
  const titlebar = document.querySelector<HTMLElement>(".titlebar");
  const stopSidebar = sidebar && titlebar ? bindLeftSidebar(sidebar, titlebar) : undefined;

  const hud = new HudController();
  const renderer = new SiliconGridRenderer({
    canvas,
    labelCanvas,
    onStatusChange: (text, healthy) => hud.setStatus(text, healthy),
    onNodeHover: (node, clientX, clientY) => {
      hud.showHoverCallout(node, clientX, clientY);
    },
    onNodeSelect: (node, clientX) => {
      // Left-click only navigates the die. The inspector card opens exclusively
      // from the right-click "Inspect Details" action.
      if (node && clientX >= 0) {
        renderer.drillIntoContainingFolder(node);
      }
    },
    onNodeContextMenu: (node, clientX, clientY) => {
      hud.showContextMenu(node, clientX, clientY);
    },
    onPathChange: (path, depth) => hud.setBreadcrumb(path, depth),
    onLoadStateChange: (message) => hud.setSynthesisState(message),
    onViewModeChange: (mode) => hud.updateViewMode(mode),
    onOrbitHintChange: (active) => hud.setOrbitHint(active),
    onZoomStateChange: (zoomed) => hud.setDieZoomState(zoomed),
  });
  let scannedDriveInfoRequest = 0;
  const refreshScannedDriveInfo = async (volume: string): Promise<void> => {
    const request = ++scannedDriveInfoRequest;
    try {
      const info = await invoke<DriveDisplayInfo>("get_drive_display_info", { volume });
      if (request === scannedDriveInfoRequest) {
        renderer.setDriveDisplayInfo(info);
        if (hud.currentVolume().toLowerCase() === volume.toLowerCase()) {
          hud.setVolumeDeviceType(volume, info.drive_type);
        }
      }
    } catch (error) {
      console.warn("Failed to read the scanned drive's display information:", error);
    }
  };
  hud.setMapUpdateHandler((discharge) => renderer.refreshGpuNodes(discharge));
  hud.setScanStartHandler(() => renderer.beginLoading("Indexing MFT & Building Die Topology..."));
  hud.setScanFailureHandler(() => renderer.cancelLoading());
  hud.setScanCompleteHandler((volume) => {
    renderer.setDieVisible(true);
    void refreshScannedDriveInfo(volume);
  });
  hud.setVolumeChangeHandler((volume) => {
    hud.setScanBaselineReady(false);
    void startDiskMonitor(volume, hud);
    void hud.refreshVolumeHealth();
  });
  hud.setCameraResetHandler(() => renderer.resetCamera());
  hud.setCameraRecenterHandler(() => renderer.recenterCamera());
  hud.setViewModeHandler((mode) => renderer.setViewMode(mode));
  hud.setRootPathHandler((path) => renderer.setRootPath(path));
  hud.setFolderNavigationHandler((depth) => renderer.navigateToBreadcrumb(depth));
  hud.setJunkHighlightHandler((enabled) => renderer.setHighlightJunk(enabled));
  hud.setCategoryVisibilityHandler((category, visible) => {
    renderer.setCategoryVisibility(category, visible);
  });
  hud.setNodeActionHandlers(
    (node, path) => renderer.drillInto(node, path),
    async (nodeIndex) => {
      try {
        await invoke("open_node_in_explorer", { nodeIndex });
        hud.setStatus("Opened selected item in File Explorer.", true);
      } catch (error) {
        hud.setStatus(`Could not open File Explorer: ${String(error)}`, false);
      }
    }
  );

  hud.setSearchFocusHandler(async (hit) => {
    try {
      const focus = await invoke<SearchFocusResult>("focus_search_result", {
        nodeIndex: hit.nodeIndex,
        expectedPath: hit.path,
      });
      renderer.requestFocusNode(focus.nodeIndex);
      renderer.refreshGpuNodes();
      hud.setStatus(`Focused ${focus.path}`, true);
    } catch (error) {
      hud.setStatus(`Could not focus the search result: ${String(error)}`, false);
    }
  });

  renderer.start();
  void hydrateVolumes(hud);
  let telemetryPollBusy = false;
  const telemetryPollId = window.setInterval(async () => {
    if (telemetryPollBusy || !("__TAURI_INTERNALS__" in window)) {
      return;
    }
    telemetryPollBusy = true;
    try {
      const telemetry = await invoke<DiskTelemetry>("get_disk_telemetry");
      hud.updateDiskTelemetry(telemetry);
    } catch (error) {
      console.warn("Live disk telemetry request failed:", error);
    } finally {
      telemetryPollBusy = false;
    }
  }, 1500);

  let stopIncrementalUpdates: (() => void) | undefined;
  let disposed = false;
  if ("__TAURI_INTERNALS__" in window) {
    void listen<IncrementalSyncReport>("incremental-index-update", ({ payload }) => {
      if (!disposed) hud.applyIncrementalReport(payload);
    }).then((unlisten) => {
      if (disposed) {
        unlisten();
      } else {
        stopIncrementalUpdates = unlisten;
      }
    }).catch((error: unknown) => console.warn("Live index event listener failed:", error));
  }

  window.addEventListener("beforeunload", () => {
    stopSidebar?.();
    hud.dispose();
    renderer.dispose();
    window.clearInterval(telemetryPollId);
    disposed = true;
    stopIncrementalUpdates?.();
  });
}

bootstrap();





