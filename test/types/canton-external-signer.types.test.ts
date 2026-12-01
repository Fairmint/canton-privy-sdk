/**
 * The SDK's signers are canton-protocol's `CantonExternalSigner` (`@fairmint/canton-protocol/signature`, a type only):
 * a server or browser `CantonPrivySigner` can be handed to any code written against it. `tsc -p tsconfig.test.json` is
 * the check.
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

/** Compiles only while a signer is assignable to canton-protocol's. */
function assignable(signer: CantonPrivySigner): CantonExternalSigner {
  return signer;
}
function assignableBrowser(signer: BrowserSigner): CantonExternalSigner {
  return signer;
}
function assignableServer(signer: ServerSigner): CantonExternalSigner {
  return signer;
}
/** The entries re-export canton-protocol's request types, not copies. */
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
