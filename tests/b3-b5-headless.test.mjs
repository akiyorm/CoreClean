import assert from "node:assert/strict";
import test from "node:test";
import { FrameScheduler, JUNK_PULSE_INTERVAL_MS } from "../src/renderer/frame_scheduler.ts";
import { coalesceVolumeRequests } from "../src/volume_health_requests.ts";

function frameClock() {
  const frames = new Map();
  const timers = new Map();
  let id = 0;
  const clock = {
    requestAnimationFrame: (callback) => (frames.set(++id, callback), id),
    cancelAnimationFrame: (frame) => frames.delete(frame),
    setTimeout: (callback, delay) => (timers.set(++id, { callback, delay }), id),
    clearTimeout: (timer) => timers.delete(timer),
  };
  const runFrame = (now) => {
    const [frame, callback] = frames.entries().next().value;
    frames.delete(frame);
    callback(now);
  };
  const runTimer = () => {
    const [timer, entry] = timers.entries().next().value;
    timers.delete(timer);
    entry.callback();
  };
  return { clock, frames, timers, runFrame, runTimer };
}

test("settled frames stop, and repeated interaction requests coalesce into one frame", () => {
  const { clock, frames, timers, runFrame } = frameClock();
  const drawn = [];
  let activity = "idle";
  const scheduler = new FrameScheduler(clock, (now) => (drawn.push(now), activity));
  scheduler.setVisible(true);
  runFrame(0);
  assert.equal(frames.size + timers.size, 0);
  activity = "motion";
  scheduler.invalidate();
  scheduler.invalidate();
  assert.equal(frames.size, 1);
  runFrame(16);
  assert.equal(frames.size, 1);
  activity = "idle";
  runFrame(32);
  assert.deepEqual(drawn, [0, 16, 32]);
  assert.equal(frames.size + timers.size, 0);
});

test("the junk pulse uses a slow timer and hiding cancels both timers and frames", () => {
  const { clock, frames, timers, runFrame, runTimer } = frameClock();
  let activity = "pulse";
  const scheduler = new FrameScheduler(clock, () => activity);
  scheduler.setVisible(true);
  runFrame(0);
  assert.equal(frames.size, 0);
  assert.equal(timers.values().next().value.delay, JUNK_PULSE_INTERVAL_MS);
  runTimer();
  assert.equal(frames.size, 1);
  scheduler.setVisible(false);
  scheduler.invalidate();
  assert.equal(frames.size + timers.size, 0);
  scheduler.setVisible(true);
  assert.equal(frames.size, 1);
  runFrame(200);
  scheduler.invalidate();
  assert.equal(timers.size, 0);
  activity = "idle";
  runFrame(216);
  assert.equal(frames.size + timers.size, 0);
  activity = "pulse";
  scheduler.invalidate();
  runFrame(232);
  scheduler.setVisible(false);
  assert.equal(frames.size + timers.size, 0);
});

test("health reads coalesce by volume and a completed scan queues one refresh", async () => {
  const calls = [];
  const request = coalesceVolumeRequests((volume) =>
    new Promise((resolve) => calls.push({ volume, resolve })));
  const first = request("C:\\");
  assert.equal(request("c:\\"), first);
  const other = request("D:\\");
  const afterScan = request("C:\\", true);
  assert.notEqual(afterScan, first);
  assert.equal(request("C:\\", true), afterScan);
  assert.equal(request("C:\\"), afterScan);
  await Promise.resolve();
  assert.deepEqual(calls.map(({ volume }) => volume), ["C:\\", "D:\\"]);
  calls[0].resolve("before");
  calls[1].resolve("other drive");
  assert.equal(await first, "before");
  assert.equal(await other, "other drive");
  assert.deepEqual(calls.map(({ volume }) => volume), ["C:\\", "D:\\", "C:\\"]);
  calls[2].resolve("after");
  assert.equal(await afterScan, "after");
});

test("a rejected health request can be retried", async () => {
  let calls = 0;
  const request = coalesceVolumeRequests(async () => {
    if (++calls === 1) throw new Error("Read failed");
    return "healthy";
  });
  await assert.rejects(request("C:\\"), /Read failed/);
  assert.equal(await request("C:\\"), "healthy");
  assert.equal(calls, 2);
});
