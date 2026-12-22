/**
 * Every entry's `CantonPrivySigner` is assignable to canton-protocol's `CantonExternalSigner`. Checked by `tsc -p
 * tsconfig.test.json`.
 */
import type {
  CantonExternalSigner,
  SignPreparedTransactionRequest,
  SignTopologyRequest,
} from "@fairmint/canton-protocol/signature";
import { describe, expect, it } from "vitest";

import type { CantonPrivySigner as BrowserSigner } from "../../src/browser.js";
import type {
  CantonPrivySigner,
  SignPreparedTransactionRequest as PrivyNodeTransactionRequest,
  SignTopologyRequest as PrivyNodeTopologyRequest,
} from "../../src/privy-node.js";
import type { CantonPrivySigner as ServerSigner } from "../../src/server.js";

function assignable(signer: CantonPrivySigner): CantonExternalSigner {
  return signer;
}
function assignableBrowser(signer: BrowserSigner): CantonExternalSigner {
  return signer;
}
function assignableServer(signer: ServerSigner): CantonExternalSigner {
  return signer;
}
/** Assignable while the entries re-export canton-protocol's request types. */
function sameRequests(
  transaction: SignPreparedTransactionRequest,
  topology: SignTopologyRequest,
): [PrivyNodeTransactionRequest, PrivyNodeTopologyRequest] {
  return [transaction, topology];
}

describe("canton-protocol CantonExternalSigner", () => {
  it("is satisfied by CantonPrivySigner from every entry (checked by tsc)", () => {
    expect(assignable).toBeTypeOf("function");
    expect(assignableBrowser).toBeTypeOf("function");
    expect(assignableServer).toBeTypeOf("function");
    expect(sameRequests).toBeTypeOf("function");
  });
});
