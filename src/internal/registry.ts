/**
 * The providers this SDK built. Keep this module free of runtime imports, so the root entry can answer {@link
 * isCantonPrivyProvider} without importing the provider core (which imports the root).
 */
import type { Cip103Provider } from "../provider/core.js";

const built = new WeakSet<object>();

export function registerCantonPrivyProvider(provider: Cip103Provider): void {
  built.add(provider);
}

/**
 * Whether `value` is a CIP-0103 provider this SDK built (either wallet kind). It never duck-types: another object with
 * the same methods is not one.
 */
export function isCantonPrivyProvider(value: unknown): value is Cip103Provider {
  return typeof value === "object" && value !== null && built.has(value);
}
