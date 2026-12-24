/**
 * 3-state Circuit Breaker (CLOSED -> OPEN -> HALF_OPEN) for resilient gateway-to-microservice calls.
 */
class CircuitBreaker {
  constructor({ name = 'service', failureThreshold = 3, cooldownMs = 15_000 } = {}) {
    this.name = name;
    this.failureThreshold = failureThreshold;
    this.cooldownMs = cooldownMs;
    this.state = 'CLOSED';
    this.failures = 0;
    this.openedAt = 0;
  }

  async exec(fn) {
    if (this.state === 'OPEN') {
      if (Date.now() - this.openedAt >= this.cooldownMs) {
        this.state = 'HALF_OPEN';
      } else {
        const err = new Error(`Circuit open for ${this.name}`);
        err.status = 503;
        throw err;
      }
    }

    try {
      const result = await fn();
      this.failures = 0;
      this.state = 'CLOSED';
      return result;
    } catch (err) {
      this.failures += 1;
      if (this.state === 'HALF_OPEN' || this.failures >= this.failureThreshold) {
        this.state = 'OPEN';
        this.openedAt = Date.now();
      }
      throw err;
    }
  }

  stats() {
    return { name: this.name, state: this.state, failures: this.failures };
  }
}

module.exports = { CircuitBreaker };
