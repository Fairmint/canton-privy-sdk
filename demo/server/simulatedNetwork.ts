/**
 * Stands in for the network: wraps `globalThis.fetch` so the simulated participant's Ledger JSON API
 * (`SIM_PARTICIPANT_URL`) and the simulated registry (`SIM_REGISTRY_URL`) answer at their fixed URLs, and passes
 * every other request to the original `fetch`. Both SDK paths then use plain URLs, as a real app does, and neither
 * path's code shows simulation plumbing. A real app installs nothing: its URLs reach a real participant and registry.
 *
 * Why the global `fetch`: DA wallet-sdk's token-standard registry client calls it and takes no `fetch` option. Its
 * ledger could take any `ledgerProvider` instead, but the path uses DA's own `LedgerProvider` over a participant URL,
 * as a real app does. The node-sdk page's registry proxy below wraps the global `fetch` too, by choice: node-sdk takes
 * `registry.fetch`, which the path leaves out as production does. Browser-safe, and imports neither SDK.
 */
import {
  SIM_PARTICIPANT_URL,
  handleSimulatedParticipant,
} from "./simulatedParticipantApi.js";
import {
  SIM_REGISTRY_URL,
  handleSimulatedRegistry,
} from "./simulatedRegistry.js";
import type { SimulationLedger } from "./simulationService.js";

/** Installs the simulated network over `globalThis.fetch`; returns the uninstall. */
export function installSimulatedNetwork(
  getLedger: () => SimulationLedger,
): () => void {
  const original = globalThis.fetch;
  // Called with its own receiver, as a browser's Window fetch expects.
  const passThrough: typeof fetch = (input, init) =>
    original.call(globalThis, input, init);
  const simulated: typeof fetch = async (input, init) => {
    const href =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.href
          : input.url;
    const origin = URL.canParse(href) ? new URL(href).origin : "";
    if (origin !== SIM_PARTICIPANT_URL && origin !== SIM_REGISTRY_URL) {
      return passThrough(input, init);
    }
    // openapi-fetch passes a `Request`; a string or URL comes with its own `init`.
    const request = new Request(input, init);
    return origin === SIM_PARTICIPANT_URL
      ? handleSimulatedParticipant(getLedger(), request)
      : handleSimulatedRegistry(request);
  };
  globalThis.fetch = simulated;
  return () => {
    if (globalThis.fetch === simulated) globalThis.fetch = original;
  };
}

/** The local server's route that answers the simulated registry for the page (`installSimulatedRegistryProxy`). */
export const SIM_REGISTRY_PROXY_PATH = "/api/simulated-registry";

/**
 * The page's side of the simulated network on the local server: requests to `SIM_REGISTRY_URL` go to the server's
 * `SIM_REGISTRY_PROXY_PATH` route, which answers them over the server's own simulation (node-sdk's wallet calls the
 * registry from the page). Every other request goes to the original `fetch`. A real app installs nothing.
 */
export function installSimulatedRegistryProxy(
  serverOrigin: string,
): () => void {
  const original = globalThis.fetch;
  // Called with its own receiver, as a browser's Window fetch expects.
  const passThrough: typeof fetch = (input, init) =>
    original.call(globalThis, input, init);
  const proxied: typeof fetch = async (input, init) => {
    // Check the origin before building a Request: `new Request(input, init)` takes over a Request input's body, so a
    // request for any other origin must go through untouched.
    const href =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.href
          : input.url;
    if (!URL.canParse(href) || new URL(href).origin !== SIM_REGISTRY_URL) {
      return passThrough(input, init);
    }
    const request = new Request(input, init);
    const url = new URL(request.url);
    const body =
      request.method === "GET" || request.method === "HEAD"
        ? undefined
        : await request.text();
    return passThrough(
      `${serverOrigin}${SIM_REGISTRY_PROXY_PATH}${url.pathname}${url.search}`,
      {
        method: request.method,
        headers: { "content-type": "application/json" },
        ...(body !== undefined ? { body } : {}),
        signal: request.signal,
      },
    );
  };
  globalThis.fetch = proxied;
  return () => {
    if (globalThis.fetch === proxied) globalThis.fetch = original;
  };
}
