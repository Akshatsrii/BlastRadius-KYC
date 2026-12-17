const crypto = require('crypto');

/**
 * Bounded in-process async worker queue with concurrency control and backpressure.
 */
class JobQueue {
  constructor({ concurrency = 2, maxQueueSize = 50, jobTtlMs = 5 * 60_000 } = {}) {
    this.concurrency = concurrency;
    this.maxQueueSize = maxQueueSize;
    this.jobTtlMs = jobTtlMs;
    this.running = 0;
    this.pending = [];
    this.jobs = new Map();
  }

  enqueue(taskFn) {
    if (this.pending.length >= this.maxQueueSize) {
      const err = new Error('Scan queue busy, retry later');
      err.status = 429;
      throw err;
    }

    const id = crypto.randomUUID();
    const record = {
      id,
      status: 'queued',
      createdAt: new Date().toISOString(),
      result: null,
      error: null,
    };
    this.jobs.set(id, record);
    this.pending.push({ id, taskFn });
    this._pruneExpired();
    this._drain();
    return id;
  }

  get(id) {
    return this.jobs.get(id) || null;
  }

  stats() {
    return {
      running: this.running,
      queued: this.pending.length,
      tracked: this.jobs.size,
    };
  }

  _drain() {
    while (this.running < this.concurrency && this.pending.length > 0) {
      const { id, taskFn } = this.pending.shift();
      const job = this.jobs.get(id);
      if (!job) continue;

      this.running += 1;
      job.status = 'running';
      job.startedAt = new Date().toISOString();

      Promise.resolve()
        .then(() => taskFn())
        .then((result) => {
          job.status = 'completed';
          job.result = result;
        })
        .catch((err) => {
          job.status = 'failed';
          job.error = err.message;
        })
        .finally(() => {
          job.finishedAt = new Date().toISOString();
          this.running -= 1;
          this._drain();
        });
    }
  }

  _pruneExpired() {
    const cutoff = Date.now() - this.jobTtlMs;
    for (const [id, job] of this.jobs.entries()) {
      if (job.finishedAt && Date.parse(job.finishedAt) < cutoff) {
        this.jobs.delete(id);
      }
    }
  }
}

module.exports = { JobQueue };
