interface VolumeRequest<T> {
  promise: Promise<T>;
  queued: boolean;
}

/** Shares an active read per volume. A completed scan can request one fresh read behind it. */
export function coalesceVolumeRequests<T>(load: (volume: string) => Promise<T>) {
  const pending = new Map<string, VolumeRequest<T>>();
  return (volume: string, fresh = false): Promise<T> => {
    const key = volume.toUpperCase();
    const current = pending.get(key);
    if (current && (!fresh || current.queued)) return current.promise;

    const run = (): Promise<T> => {
      request.queued = false;
      return load(key);
    };
    const promise = current ? current.promise.then(run, run) : Promise.resolve().then(run);
    const request = { promise, queued: current !== undefined };
    pending.set(key, request);
    const clear = (): void => {
      if (pending.get(key) === request) pending.delete(key);
    };
    void promise.then(clear, clear);
    return promise;
  };
}
