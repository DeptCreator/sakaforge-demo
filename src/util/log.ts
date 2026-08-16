/**
 * Polygon server diagnostic logging. Intentionally the ONLY console usage in
 * this repo — declared via Cleanliness override in phase-1 spec (dev target).
 */
export function log(...args: unknown[]): void {
  console.log('[polygon]', ...args);
}
