/**
 * Concurrency-limited, delay-spaced request queue.
 *
 * Being non-intrusive is not only about *what* we request but *how fast*. A
 * burst of a hundred parallel requests looks like an attack to any WAF and can
 * genuinely degrade a small site, so every outbound request funnels through
 * here: at most `concurrency` in flight, and at least `delayMs` between
 * dispatches to the same scan target.
 */
export class RequestQueue {
  #concurrency;
  #delayMs;
  #active = 0;
  #lastDispatch = 0;
  #pending = [];
  #draining = false;

  constructor({ concurrency = 4, delayMs = 150 } = {}) {
    this.#concurrency = Math.max(1, concurrency);
    this.#delayMs = Math.max(0, delayMs);
  }

  /** Queue a task, resolving with its result once it eventually runs. */
  push(task) {
    return new Promise((resolve, reject) => {
      this.#pending.push({ task, resolve, reject });
      this.#drain();
    });
  }

  get pendingCount() {
    return this.#pending.length;
  }

  async #drain() {
    if (this.#draining) return;
    this.#draining = true;

    while (this.#pending.length > 0 && this.#active < this.#concurrency) {
      const wait = this.#lastDispatch + this.#delayMs - Date.now();
      if (wait > 0) {
        await new Promise((resolve) => setTimeout(resolve, wait));
        continue;
      }

      const entry = this.#pending.shift();
      this.#lastDispatch = Date.now();
      this.#active += 1;

      Promise.resolve()
        .then(entry.task)
        .then(entry.resolve, entry.reject)
        .finally(() => {
          this.#active -= 1;
          this.#drain();
        });
    }

    this.#draining = false;
  }
}

/**
 * Hard ceiling on how many requests a single scan may issue. Prevents a
 * misbehaving check (or a redirect loop) from hammering a target.
 */
export class RequestBudget {
  constructor(max) {
    this.max = max;
    this.used = 0;
  }

  get remaining() {
    return Math.max(0, this.max - this.used);
  }

  get exhausted() {
    return this.used >= this.max;
  }

  consume() {
    if (this.exhausted) {
      const error = new Error(`Scan request budget of ${this.max} requests exhausted.`);
      error.code = 'BUDGET_EXHAUSTED';
      throw error;
    }
    this.used += 1;
  }
}
