/**
 * The public `hashingSchemeVersion` option takes only the schemes the SDK accepts at runtime (V2, V3 and V4): a scheme
 * canton-protocol does not hash must not type-check either. `tsc -p tsconfig.test.json` is the check.
 */
import { describe, expect, it } from "vitest";

import type { CantonWalletSdkPrepareOptions as BrowserOptions } from "../../src/browser.js";
import { PRIVY_HASHING_SCHEMES } from "../../src/internal/hashing-schemes.js";
import type { CantonWalletSdkPrepareOptions as PrivyNodeOptions } from "../../src/privy-node.js";
import type {
  CantonHashingScheme,
  CantonWalletSdkPrepareOptions as ServerOptions,
} from "../../src/server.js";

type Scheme = NonNullable<BrowserOptions["hashingSchemeVersion"]>;

const v2: Scheme = "HASHING_SCHEME_VERSION_V2";
const v3: Scheme = "HASHING_SCHEME_VERSION_V3";
const v4: Scheme = "HASHING_SCHEME_VERSION_V4";
// @ts-expect-error A scheme the SDK does not hash is refused at runtime, so the type refuses it too.
const v5: Scheme = "HASHING_SCHEME_VERSION_V5";
const same: [
  NonNullable<ServerOptions["hashingSchemeVersion"]>,
  NonNullable<PrivyNodeOptions["hashingSchemeVersion"]>,
  CantonHashingScheme,
] = [v2, v3, v4];

describe("hashingSchemeVersion types", () => {
  it("are exactly the schemes accepted at runtime", () => {
    expect([v2, v3, v4]).toEqual([...PRIVY_HASHING_SCHEMES]);
    expect(PRIVY_HASHING_SCHEMES).not.toContain(v5);
    expect(same).toHaveLength(3);
  });
});
