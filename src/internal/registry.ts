/**
 * The providers this SDK built. A module of its own, with no runtime imports, so the root entry can answer
 * {@link isCantonPrivyProvider} without importing the provider core (which imports the root). Not a package entry point.
 */
import type { CantonPrivyCip103Provider } from "../provider/core.js";

const built = new WeakSet<object>();

/** Records a provider the SDK built. Called by the provider core only. */
export function registerCantonPrivyProvider(
  provider: CantonPrivyCip103Provider,
): void {
  built.add(provider);
}

/**
 * Whether `value` is a CIP-0103 provider this SDK built (either wallet kind). It never duck-types: an object with the
 * same methods that the SDK did not build is not one.
 */
export function isCantonPrivyProvider(
  value: unknown,
): value is CantonPrivyCip103Provider {
  return typeof value === "object" && value !== null && built.has(value);
}
