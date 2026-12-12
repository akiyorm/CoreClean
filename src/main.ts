import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import "./styles.css";
import { GpuNodeRect, SiliconGridRenderer } from "./renderer/silicon_grid";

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
  total_matched_files: number;
  total_bytes_targeted: number;
  total_bytes_freed: number;
  total_skipped_locked: number;
  total_failed: number;
  total_blocked_safelist: number;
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
  private readonly refreshPreviewBtnEl: HTMLButtonElement;
  private readonly executeCleanBtnEl: HTMLButtonElement;
  private readonly confirmCleanPanelEl: HTMLElement;
  private readonly confirmCleanSummaryEl: HTMLElement;
  private readonly confirmCleanBtnEl: HTMLButtonElement;
  private readonly cancelCleanBtnEl: HTMLButtonElement;
  private readonly resetCameraBtnEl: HTMLButtonElement;
  private readonly recenterBtnEl: HTMLButtonElement;
  private readonly view2dBtnEl: HTMLButtonElement;
  private readonly view3dBtnEl: HTMLButtonElement;
  private readonly orbitHintEl: HTMLElement;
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
  private readonly mapOutdatedBtnEl: HTMLButtonElement;
  private readonly contextMenuEl: HTMLElement;
  private readonly contextMenuButtons: HTMLButtonElement[];
  private readonly auditPanelEl: HTMLDetailsElement;
  private readonly hoverCalloutEl: HTMLElement;
  private readonly hoverCalloutNameEl: HTMLElement;
  private readonly hoverCalloutCategoryEl: HTMLElement;
  private readonly hoverCalloutSizeEl: HTMLElement;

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
  private volumeChangeHandler: ((volume: string) => void) | null = null;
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
  private lastChangedItems = 0;
  private scanBaselineReady = false;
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
    const refreshPreviewBtnEl = document.getElementById("btn-refresh-preview");
    const executeCleanBtnEl = document.getElementById("btn-execute-clean");
    const confirmCleanPanelEl = document.getElementById("confirm-clean-panel");
    const confirmCleanSummaryEl = document.getElementById("confirm-clean-summary");
    const confirmCleanBtnEl = document.getElementById("btn-confirm-clean");
    const cancelCleanBtnEl = document.getElementById("btn-cancel-clean");
    const resetCameraBtnEl = document.getElementById("btn-reset-camera");
    const recenterBtnEl = document.getElementById("btn-recenter");
    const view2dBtnEl = document.getElementById("btn-view-2d");
    const view3dBtnEl = document.getElementById("btn-view-3d");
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
    const mapOutdatedBtnEl = document.getElementById("btn-map-outdated");
    const contextMenuEl = document.getElementById("node-context-menu");
    const auditPanelEl = document.getElementById("audit-history-panel");
    const hoverCalloutEl = document.getElementById("map-hover-callout");
    const hoverCalloutNameEl = document.getElementById("map-hover-name");
    const hoverCalloutCategoryEl = document.getElementById("map-hover-category");
    const hoverCalloutSizeEl = document.getElementById("map-hover-size");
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
      !(refreshPreviewBtnEl instanceof HTMLButtonElement) ||
      !(executeCleanBtnEl instanceof HTMLButtonElement) ||
      !confirmCleanPanelEl ||
      !confirmCleanSummaryEl ||
      !(confirmCleanBtnEl instanceof HTMLButtonElement) ||
      !(cancelCleanBtnEl instanceof HTMLButtonElement) ||
      !(resetCameraBtnEl instanceof HTMLButtonElement) ||
      !(recenterBtnEl instanceof HTMLButtonElement) ||
      !(view2dBtnEl instanceof HTMLButtonElement) ||
      !(view3dBtnEl instanceof HTMLButtonElement) ||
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
      !(mapOutdatedBtnEl instanceof HTMLButtonElement) ||
      !contextMenuEl ||
      !(auditPanelEl instanceof HTMLDetailsElement) ||
      !(auditToggleBtn instanceof HTMLButtonElement) ||
      !(minimizeWindowBtn instanceof HTMLButtonElement) ||
      !(maximizeWindowBtn instanceof HTMLButtonElement) ||
      !(closeWindowBtn instanceof HTMLButtonElement) ||
      !hoverCalloutEl ||
      !hoverCalloutNameEl ||
      !hoverCalloutCategoryEl ||
      !hoverCalloutSizeEl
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
    this.refreshPreviewBtnEl = refreshPreviewBtnEl;
    this.executeCleanBtnEl = executeCleanBtnEl;
    this.confirmCleanPanelEl = confirmCleanPanelEl;
    this.confirmCleanSummaryEl = confirmCleanSummaryEl;
    this.confirmCleanBtnEl = confirmCleanBtnEl;
    this.cancelCleanBtnEl = cancelCleanBtnEl;
    this.resetCameraBtnEl = resetCameraBtnEl;
    this.recenterBtnEl = recenterBtnEl;
    this.view2dBtnEl = view2dBtnEl;
    this.view3dBtnEl = view3dBtnEl;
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
    this.mapOutdatedBtnEl = mapOutdatedBtnEl;
    this.contextMenuEl = contextMenuEl;
    this.auditPanelEl = auditPanelEl;
    this.hoverCalloutEl = hoverCalloutEl;
    this.hoverCalloutNameEl = hoverCalloutNameEl;
    this.hoverCalloutCategoryEl = hoverCalloutCategoryEl;
    this.hoverCalloutSizeEl = hoverCalloutSizeEl;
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
    this.mapOutdatedBtnEl.addEventListener("click", () => {
      void this.runVolumeScan();
    });
    auditToggleBtn.addEventListener("click", () => {
      this.drawerEl.hidden = !this.drawerEl.hidden;
      this.auditPanelEl.open = true;
      if (!this.drawerEl.hidden) {
        void this.refreshAuditHistory();
      }
    });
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
      if (!this.contextMenuEl.contains(event.target as Node)) {
        this.closeContextMenu();
      }
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        this.closeContextMenu();
      }
    });
    window.addEventListener("resize", () => this.closeContextMenu());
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
      void this.runCleanerPass(false);
    });

    this.refreshPreviewBtnEl.addEventListener("click", () => {
      void this.runCleanerPass(false);
    });

    this.executeCleanBtnEl.addEventListener("click", () => {
      this.showCleanConfirmation();
    });

    this.confirmCleanBtnEl.addEventListener("click", () => {
      this.confirmCleanPanelEl.hidden = true;
      void this.runCleanerPass(true);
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
    this.view2dBtnEl.addEventListener("click", () => this.requestViewMode("2d"));
    this.view3dBtnEl.addEventListener("click", () => this.requestViewMode("3d"));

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
      void this.runCleanerPass(false);
    });

    for (const button of this.categoryButtons) {
      button.addEventListener("click", () => {
        const category = Number(button.dataset.category);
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
  }

  public setStatus(text: string, healthy: boolean): void {
    if (this.lastStatusText !== text) {
      this.statusTextEl.textContent = text;
      this.lastStatusText = text;
    }
    if (this.lastHealthy !== healthy) {
      this.statusDotEl.classList.toggle("status-ready", healthy);
      this.statusDotEl.classList.toggle("status-error", !healthy);
      this.lastHealthy = healthy;
    }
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

    const key = `${node.nodeIndex}:${node.name}:${node.sizeBytes}:${node.category}`;
    if (this.hoverCalloutKey !== key) {
      this.hoverCalloutNameEl.textContent = node.name || node.path;
      this.hoverCalloutCategoryEl.textContent = node.category;
      this.hoverCalloutSizeEl.textContent = formatBytesHuman(node.sizeBytes);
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
    this.view2dBtnEl.setAttribute("aria-pressed", String(!is3d));
    this.view3dBtnEl.setAttribute("aria-pressed", String(is3d));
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
    const canOpenFolder = node.isDirectory;
    const canOpenExplorer = Boolean(node.path);
    const canPreview = node.reclaimable;
    const availability: Record<string, boolean> = {
      "open-folder": canOpenFolder,
      "open-explorer": canOpenExplorer,
      "copy-path": canOpenExplorer,
      "preview-clean": canPreview,
      inspect: true,
    };
    for (const button of this.contextMenuButtons) {
      button.disabled = !availability[button.dataset.contextAction ?? ""];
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
      case "open-folder":
        if (node.isDirectory) {
          this.openFolderHandler?.(node, node.path);
        }
        break;
      case "open-explorer":
        if (node.path) {
          await this.openExplorerHandler?.(node.nodeIndex);
        }
        break;
      case "copy-path":
        try {
          await navigator.clipboard.writeText(node.path);
          this.setStatus("Copied the selected path to the clipboard.", true);
        } catch (error) {
          this.setStatus(`Could not copy the selected path: ${String(error)}`, false);
        }
        break;
      case "preview-clean":
        if (node.reclaimable) {
          await this.runCleanerPass(false);
        }
        break;
      case "inspect":
        this.inspectNode(node);
        break;
      default:
        this.setStatus(`Unknown context menu action: ${action}`, false);
    }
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
    this.lastChangedItems = telemetry.changed_items;
    const total = Math.max(0, telemetry.total_bytes);
    const free = Math.min(total, Math.max(0, telemetry.free_bytes));
    const used = Math.max(0, total - free);
    const usedPercent = total > 0 ? (used / total) * 100 : 0;
    const capacityText = `${telemetry.volume} · ${formatBytesHuman(used)} used · ${formatBytesHuman(free)} free`;
    const telemetryKey = [
      telemetry.volume,
      telemetry.total_bytes,
      telemetry.free_bytes,
      telemetry.changed_items,
      telemetry.io_active,
      telemetry.journal_status,
    ].join("|");
    if (this.lastDiskTelemetryKey !== telemetryKey) {
      this.diskCapacityEl.textContent = capacityText;
      this.diskCapacityFillEl.style.width = `${usedPercent.toFixed(1)}%`;
      this.diskCapacityFillEl.setAttribute("aria-valuenow", usedPercent.toFixed(1));
      this.diskCapacityEl.title = telemetry.journal_status || "NTFS capacity is current.";
      this.mapOutdatedBtnEl.hidden = !this.scanBaselineReady || telemetry.changed_items <= 0;
      if (telemetry.changed_items > 0) {
        this.mapOutdatedBtnEl.textContent =
          `Map Outdated · Refresh (${telemetry.changed_items.toLocaleString("en-US")} changes)`;
      }
      this.lastDiskTelemetryKey = telemetryKey;
    }
    this.diskIoPulseEl.classList.toggle("is-active", telemetry.io_active);
  }

  public setScanBaselineReady(ready: boolean): void {
    this.scanBaselineReady = ready;
    this.mapOutdatedBtnEl.hidden = !ready || this.lastChangedItems <= 0;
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
    this.selectedNodeDetailsEl.textContent = [
      `Size: ${formatBytesHuman(inspection.size_bytes)}`,
      `Category: ${inspection.category}`,
      `Junk: ${inspection.junk ? "Yes" : "No"}`,
      `Reclaimable: ${inspection.reclaimable ? "Yes" : "No"}`,
    ].join(" · ");
    this.openFolderBtnEl.disabled = !node.isDirectory;
    this.openExplorerBtnEl.disabled = false;
    this.selectedNodeCardEl.hidden = false;
  }

  private showCleanConfirmation(): void {
    if (this.busy) {
      return;
    }
    if (!this.lastDryRunReport) {
      this.setStatus("Run a fresh Dry-Run Preview before confirming cleanup.", false);
      return;
    }
    const files = this.lastDryRunReport.total_matched_files.toLocaleString("en-US");
    const reclaimable = formatBytesHuman(this.lastDryRunReport.total_bytes_targeted);
    this.confirmCleanSummaryEl.textContent =
      `This will attempt to remove ${files} files (${reclaimable}). ` +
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
        const mode = entry.dry_run ? "Dry-Run" : "Executed";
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
          `${entry.blocked_safelist} safelist blocked`;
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
      option.textContent = `${vol} (NTFS)`;
      if (vol === currentValue) {
        option.selected = true;
      }
      fragment.appendChild(option);
    }
    this.volumeSelectEl.replaceChildren(fragment);
    this.volumeChangeHandler?.(this.volumeSelectEl.value);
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
    this.setBusyState(true);
    this.scanStartHandler?.();
    this.setStatus(`Scanning ${volume} via raw NTFS $MFT...`, true);

    try {
      const summary = await invoke<ScanSummary>("scan_volume", { volume });
      await startDiskMonitor(volume, this);
      this.setScanBaselineReady(true);
      this.rootPathHandler?.(summary.volume);
      this.setReclaimableTotal(null);
      this.mapUpdateHandler?.(false);
      const formattedSize = formatBytesHuman(summary.total_bytes);
      this.setStatus(
        `Indexed ${summary.total_files.toLocaleString("en-US")} files (${formattedSize}) in ${summary.elapsed_ms} ms`,
        true
      );
      console.info(
        `[CoreClean v1.0.0] ${summary.volume} Top Directories:`,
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

  public async runCleanerPass(execute: boolean): Promise<void> {
    if (this.busy) {
      return;
    }
    if (!("__TAURI_INTERNALS__" in window)) {
      this.setStatus("Tauri IPC unavailable in standalone browser mode", false);
      return;
    }

    if (!execute) {
      this.lastDryRunReport = null;
    }
    this.setBusyState(true);
    this.setStatus(
      execute
        ? "Executing deterministic cleanup with safelist verification..."
        : "Evaluating deterministic TOML cleaner rules (Dry-Run)...",
      true
    );

    try {
      const report = await invoke<CleanReport>("preview_or_clean", {
        options: {
          execute,
          rule_ids: [],
          schedule_locked_on_reboot: false,
        },
      });

      if (execute) {
        await startDiskMonitor(this.volumeSelectEl.value, this);
      }
      this.lastDryRunReport = report.dry_run ? report : null;
      this.setReclaimableTotal(
        report.dry_run ? report.total_bytes_targeted : 0
      );
      this.mapUpdateHandler?.(execute && report.total_bytes_freed > 0);
      this.renderCleanReport(report);
      this.drawerEl.hidden = false;
      this.confirmCleanPanelEl.hidden = true;

      if (report.dry_run) {
        this.setStatus(
          `Dry-Run: ${report.total_matched_files.toLocaleString("en-US")} files (${formatBytesHuman(report.total_bytes_targeted)}) ready`,
          true
        );
      } else {
        this.setStatus(
          `Cleaned ${formatBytesHuman(report.total_bytes_freed)} (${report.total_skipped_locked} locked/process guarded, ${report.total_failed} failed)`,
          true
        );
      }
      if (report.audit_log_path.startsWith("audit_log_skipped")) {
        this.setStatus(
          `Cleaner finished, but SQLite audit logging failed: ${report.audit_log_path}`,
          false
        );
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      this.setStatus(`Cleaner Error: ${message}`, false);
    } finally {
      this.setBusyState(false);
    }
  }

  private renderCleanReport(report: CleanReport): void {
    const metricsFrag = document.createDocumentFragment();
    const cells: Array<[string, string]> = [
      ["Mode", report.dry_run ? "Dry-Run Preview" : "Executed"],
      ["Matched Files", report.total_matched_files.toLocaleString("en-US")],
      [
        report.dry_run ? "Reclaimable" : "Freed Space",
        formatBytesHuman(
          report.dry_run ? report.total_bytes_targeted : report.total_bytes_freed
        ),
      ],
      [
        "Locked / Failed / Blocked",
        `${report.total_skipped_locked} / ${report.total_failed} / ${report.total_blocked_safelist}`,
      ],
    ];

    for (const [label, val] of cells) {
      const cell = document.createElement("div");
      cell.className = "metric-cell";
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
      metaEl.textContent =
        `${rule.matched_files.toLocaleString("en-US")} files · ${rule.skipped_locked} locked/process guarded · ` +
        `${rule.failed} failed · ${rule.blocked_safelist} safelist blocked`;

      info.append(nameEl, metaEl);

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
      heading.textContent = "Locked, process-guarded, and failed items";
      rulesFrag.appendChild(heading);
      for (const item of report.issue_items.slice(0, 40)) {
        const row = document.createElement("div");
        row.className = "issue-row";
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

function bootstrap(): void {
  document.addEventListener("contextmenu", (event) => {
    event.preventDefault();
  });
  const canvas = document.getElementById("silicon-canvas");
  const labelCanvas = document.getElementById("labels-canvas");
  if (!(canvas instanceof HTMLCanvasElement) || !(labelCanvas instanceof HTMLCanvasElement)) {
    throw new Error("Silicon viewport or text overlay canvas was not found.");
  }

  const hud = new HudController();
  const renderer = new SiliconGridRenderer({
    canvas,
    labelCanvas,
    onStatusChange: (text, healthy) => hud.setStatus(text, healthy),
    onNodeHover: (node, clientX, clientY) => {
      hud.showHoverCallout(node, clientX, clientY);
    },
    onNodeSelect: (node) => {
      const inspection = hud.inspectNode(node);
      if (node && inspection?.is_directory) {
        renderer.drillInto(node, inspection.path);
      }
    },
    onNodeContextMenu: (node, clientX, clientY) => {
      hud.showContextMenu(node, clientX, clientY);
    },
    onPathChange: (path, depth) => hud.setBreadcrumb(path, depth),
    onLoadStateChange: (message) => hud.setSynthesisState(message),
    onViewModeChange: (mode) => hud.updateViewMode(mode),
    onOrbitHintChange: (active) => hud.setOrbitHint(active),
  });
  hud.setMapUpdateHandler((discharge) => renderer.refreshGpuNodes(discharge));
  hud.setScanStartHandler(() => renderer.beginLoading("Indexing MFT & Building Die Topology..."));
  hud.setScanFailureHandler(() => renderer.cancelLoading());
  hud.setVolumeChangeHandler((volume) => {
    hud.setScanBaselineReady(false);
    void startDiskMonitor(volume, hud);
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

  window.addEventListener("beforeunload", () => {
    renderer.dispose();
    window.clearInterval(telemetryPollId);
  });
}

bootstrap();
