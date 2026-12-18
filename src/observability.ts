import type { MiddlewareHandler } from "hono";

interface Histogram {
  count: number;
  sumMs: number;
  maxMs: number;
  minMs: number;
}

export class Metrics {
  private readonly counters = new Map<string, number>();
  private readonly histograms = new Map<string, Histogram>();

  increment(name: string, amount = 1): void {
    this.counters.set(name, (this.counters.get(name) ?? 0) + amount);
  }

  observe(name: string, durationMs: number): void {
    const current = this.histograms.get(name);
    if (!current) {
      this.histograms.set(name, { count: 1, sumMs: durationMs, minMs: durationMs, maxMs: durationMs });
      return;
    }
    current.count += 1;
    current.sumMs += durationMs;
    current.minMs = Math.min(current.minMs, durationMs);
    current.maxMs = Math.max(current.maxMs, durationMs);
  }

  snapshot() {
    return {
      counters: Object.fromEntries([...this.counters.entries()].sort(([a], [b]) => a.localeCompare(b))),
      histograms: Object.fromEntries([...this.histograms.entries()]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([name, value]) => [name, {
          count: value.count,
          avgMs: Number((value.sumMs / value.count).toFixed(2)),
          minMs: Number(value.minMs.toFixed(2)),
          maxMs: Number(value.maxMs.toFixed(2)),
        }])),
    };
  }
}

export const metrics = new Metrics();

export function metricsMiddleware(prefix: string): MiddlewareHandler {
  return async (c, next) => {
    const started = performance.now();
    await next();
    const duration = performance.now() - started;
    const route = c.req.routePath || c.req.path;
    const status = c.res.status;
    metrics.increment(`${prefix}.requests.total`);
    metrics.increment(`${prefix}.requests.${Math.floor(status / 100)}xx`);
    metrics.observe(`${prefix}.request.duration`, duration);
    metrics.observe(`${prefix}.route.${c.req.method}.${route}`, duration);
  };
}
