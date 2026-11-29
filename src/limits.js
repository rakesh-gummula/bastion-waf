export class Buckets {
  constructor(capacity = 10000) {
    this.capacity = capacity;
    this.entries = new Map();
  }
  take(key, perMinute, burst, now = performance.now()) {
    let b = this.entries.get(key);
    if (!b) {
      if (this.entries.size >= this.capacity) return false;
      b = {
        tokens: burst,
        last: now,
        expires: now
      };
      this.entries.set(key, b);
    }
    b.tokens = Math.min(burst, b.tokens + Math.max(0, now - b.last) * perMinute / 60000);
    b.last = now;
    if (b.tokens >= 1) {
      b.tokens--;
      b.expires = now + (burst - b.tokens) * 60000 / perMinute;
      return true;
    }
    return false;
  }
  prune(now = performance.now()) {
    for (const [key, b] of this.entries) if (b.expires <= now) this.entries.delete(key);
  }
}
