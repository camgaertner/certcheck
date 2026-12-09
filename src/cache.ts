export class ExpiringCache<V> {
  private readonly entries = new Map<string, { value: V; expiresAt: number }>();

  constructor(private readonly maxEntries: number) {}

  get(key: string): V | undefined {
    const entry = this.entries.get(key);
    if (entry === undefined) return undefined;
    if (entry.expiresAt <= Date.now()) {
      this.entries.delete(key);
      return undefined;
    }
    return entry.value;
  }

  set(key: string, value: V, expiresAt: number): string | undefined {
    this.entries.set(key, { value, expiresAt });
    if (this.entries.size <= this.maxEntries) return undefined;
    return this.evictOldest();
  }

  private evictOldest(): string | undefined {
    let evictKey: string | undefined;
    let smallestExpiry = Infinity;
    for (const [key, entry] of this.entries) {
      if (entry.expiresAt < smallestExpiry) {
        smallestExpiry = entry.expiresAt;
        evictKey = key;
      }
    }
    if (evictKey !== undefined) this.entries.delete(evictKey);
    return evictKey;
  }
}
