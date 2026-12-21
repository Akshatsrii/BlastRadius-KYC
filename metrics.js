/**
 * Bounded circular ring-buffer latency & request telemetry collector.
 * Computes exact p50 / p95 / p99 latencies in O(N log N) over a fixed window (N <= 1000).
 */
class MetricsCollector {
  constructor({ windowSize = 1000 } = {}) {
    this.windowSize = windowSize;
    this.latencies = [];
    this.cursor = 0;
    this.totalRequests = 0;
    this.totalErrors = 0;
    this.byRoute = new Map();
    this.startedAt = Date.now();
  }

  record(routeKey, statusCode, durationMs) {
    this.totalRequests += 1;
    if (statusCode >= 500) this.totalErrors += 1;

    if (this.latencies.length < this.windowSize) {
      this.latencies.push(durationMs);
    } else {
      this.latencies[this.cursor] = durationMs;
      this.cursor = (this.cursor + 1) % this.windowSize;
    }

    const bucket = this.byRoute.get(routeKey) || { count: 0, errors: 0 };
    bucket.count += 1;
    if (statusCode >= 400) bucket.errors += 1;
    this.byRoute.set(routeKey, bucket);
  }

  percentile(sorted, p) {
    if (sorted.length === 0) return 0;
    const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
    return Number(sorted[idx].toFixed(2));
  }

  snapshot({ cacheStats, queueStats } = {}) {
    const sorted = [...this.latencies].sort((a, b) => a - b);
    return {
      uptimeSec: Math.floor((Date.now() - this.startedAt) / 1000),
      requests: {
        total: this.totalRequests,
        serverErrors: this.totalErrors,
        routes: Object.fromEntries(this.byRoute.entries()),
      },
      latencyMs: {
        sampleSize: sorted.length,
        p50: this.percentile(sorted, 50),
        p95: this.percentile(sorted, 95),
        p99: this.percentile(sorted, 99),
      },
      cache: cacheStats || null,
      queue: queueStats || null,
    };
  }

  toPrometheus({ cacheStats, queueStats } = {}) {
    const snap = this.snapshot({ cacheStats, queueStats });
    const lines = [
      '# HELP blastradius_requests_total Total HTTP requests handled',
      '# TYPE blastradius_requests_total counter',
      `blastradius_requests_total ${snap.requests.total}`,
      '# HELP blastradius_latency_ms Request latency percentiles',
      '# TYPE blastradius_latency_ms gauge',
      `blastradius_latency_ms{quantile="0.5"} ${snap.latencyMs.p50}`,
      `blastradius_latency_ms{quantile="0.95"} ${snap.latencyMs.p95}`,
      `blastradius_latency_ms{quantile="0.99"} ${snap.latencyMs.p99}`,
    ];
    if (cacheStats) {
      lines.push(`blastradius_cache_hits_total ${cacheStats.hits}`);
      lines.push(`blastradius_cache_misses_total ${cacheStats.misses}`);
    }
    if (queueStats) {
      lines.push(`blastradius_queue_running ${queueStats.running}`);
      lines.push(`blastradius_queue_queued ${queueStats.queued}`);
    }
    return `${lines.join('\n')}\n`;
  }
}

module.exports = { MetricsCollector };
