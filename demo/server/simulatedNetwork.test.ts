import { afterEach, describe, expect, it, vi } from "vitest";

import {
  installSimulatedNetwork,
  installSimulatedRegistryProxy,
} from "./simulatedNetwork.js";
import type { SimulationLedger } from "./simulationService.js";

/** A global fetch that throws "Illegal invocation" unless it is called with `globalThis` as its receiver. */
function receiverCheckingFetch() {
  const receivers: unknown[] = [];
  const urls: string[] = [];
  const fetch = function (this: unknown, input: string | URL | Request) {
    receivers.push(this);
    urls.push(input instanceof Request ? input.url : String(input));
    if (this !== globalThis) throw new TypeError("Illegal invocation");
    return Promise.resolve(new Response("{}"));
  };
  vi.stubGlobal("fetch", fetch);
  return { fetch, receivers, urls };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("the simulated network's pass-through", () => {
  it("calls the original fetch as globalThis.fetch (installSimulatedNetwork)", async () => {
    const { fetch, receivers, urls } = receiverCheckingFetch();
    const uninstall = installSimulatedNetwork(
      () => ({}) as unknown as SimulationLedger,
    );
    try {
      await globalThis.fetch("https://elsewhere.example/x");
      expect(urls).toEqual(["https://elsewhere.example/x"]);
      expect(receivers).toEqual([globalThis]);
    } finally {
      uninstall();
    }
    expect(globalThis.fetch).toBe(fetch);
  });

  it("calls the original fetch as globalThis.fetch (installSimulatedRegistryProxy)", async () => {
    const { fetch, receivers, urls } = receiverCheckingFetch();
    const uninstall = installSimulatedRegistryProxy("https://demo.example");
    try {
      await globalThis.fetch("https://elsewhere.example/y");
      expect(urls).toEqual(["https://elsewhere.example/y"]);
      expect(receivers).toEqual([globalThis]);
    } finally {
      uninstall();
    }
    expect(globalThis.fetch).toBe(fetch);
  });

  it("passes a Request POST for another origin through with its body intact (installSimulatedRegistryProxy)", async () => {
    const bodies: string[] = [];
    vi.stubGlobal(
      "fetch",
      async function (this: unknown, input: string | URL | Request) {
        if (input instanceof Request) bodies.push(await input.text());
        return new Response("{}");
      },
    );
    const uninstall = installSimulatedRegistryProxy("https://demo.example");
    try {
      await globalThis.fetch(
        new Request("https://elsewhere.example/z", {
          method: "POST",
          body: '{"a":1}',
        }),
      );
      expect(bodies).toEqual(['{"a":1}']);
    } finally {
      uninstall();
    }
  });
});
