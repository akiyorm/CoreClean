export const JUNK_PULSE_INTERVAL_MS = 125;

type FrameActivity = "idle" | "pulse" | "motion";
type FrameClock = Pick<Window, "requestAnimationFrame" | "cancelAnimationFrame" | "setTimeout" | "clearTimeout">;

export class FrameScheduler {
  private readonly clock: FrameClock;
  private readonly render: (nowMs: number) => FrameActivity;
  private frameId: number | null = null;
  private pulseTimer: number | null = null;
  private visible = false;
  private disposed = false;

  constructor(clock: FrameClock, render: (nowMs: number) => FrameActivity) {
    this.clock = clock;
    this.render = render;
  }

  public setVisible(visible: boolean): void {
    if (this.disposed || visible === this.visible) return;
    this.visible = visible;
    if (visible) {
      this.invalidate();
    } else {
      this.cancel();
    }
  }

  public invalidate(): void {
    if (!this.visible || this.disposed) return;
    if (this.pulseTimer !== null) {
      this.clock.clearTimeout(this.pulseTimer);
      this.pulseTimer = null;
    }
    if (this.frameId === null) {
      this.frameId = this.clock.requestAnimationFrame((nowMs) => this.runFrame(nowMs));
    }
  }

  public dispose(): void {
    this.disposed = true;
    this.cancel();
  }

  private runFrame(nowMs: number): void {
    this.frameId = null;
    if (!this.visible || this.disposed) return;
    const activity = this.render(nowMs);
    if (activity === "motion") {
      this.invalidate();
    } else if (activity === "pulse" && this.visible && !this.disposed && this.frameId === null) {
      this.pulseTimer = this.clock.setTimeout(() => {
        this.pulseTimer = null;
        this.invalidate();
      }, JUNK_PULSE_INTERVAL_MS);
    }
  }

  private cancel(): void {
    if (this.frameId !== null) {
      this.clock.cancelAnimationFrame(this.frameId);
      this.frameId = null;
    }
    if (this.pulseTimer !== null) {
      this.clock.clearTimeout(this.pulseTimer);
      this.pulseTimer = null;
    }
  }
}
