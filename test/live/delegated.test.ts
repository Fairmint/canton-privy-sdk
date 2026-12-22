/**
 * Live check of a delegated wallet's `override_policy_ids`. The users are new, with `example.com` emails nobody can
 * sign in with, so no login is involved. The signer is a key quorum of a key made for the test and discarded. See
 * support.ts for configuration, what is skipped and what is never printed.
 */
import { describe, expect, it } from "vitest";

import {
  createPrivyKeyQuorum,
  pregenerateCantonPrivyUserWallet,
  privyServerWallets,
} from "../../src/privy-node.js";
import {
  failureOf,
  fixedHashHex,
  idempotencyKey,
  live,
  liveClient,
  resourceName,
  SHARED_POLICY_NAME,
  sharedPolicy,
  throwawayKey,
  TIMEOUT_MS,
  verifiesEd25519,
} from "./support.js";

/** 1 January 2100, UTC: fixed, so every run finds the same policy and it stays "not yet valid". */
const NOT_YET_VALID_FROM_MS = Date.UTC(2100, 0, 1);

describe.skipIf(!live)("live Privy: delegated wallet", () => {
  it(
    "override_policy_ids is honoured for a delegated canton raw sign (allowed now, refused when not yet valid)",
    async () => {
      const privy = liveClient();
      const key = await throwawayKey();
      const signerQuorum = await createPrivyKeyQuorum({
        client: privy,
        userIds: [],
        publicKeysDer: [key.publicKeyDer],
        threshold: 1,
        displayName: resourceName("override"),
      });
      // Shared across runs, by fixed names: Privy cannot delete a policy and caps an app's count.
      const notYetPolicyId = await sharedPolicy(
        privy,
        "canton-privy-sdk live checks: not yet valid",
        { validFromMs: NOT_YET_VALID_FROM_MS },
      );
      const nowPolicyId = await sharedPolicy(privy, SHARED_POLICY_NAME);
      const adapter = privyServerWallets(privy, {
        authorizationKey: key.privateKey,
      });
      if (!adapter.appAuthorizationKey) {
        throw new Error("privyServerWallets lacks appAuthorizationKey");
      }
      const { keyRef } = await adapter.appAuthorizationKey({});

      const sign = async (variant: "allow" | "deny", policyId: string) => {
        // Privy refuses `wallets` on user creation, so the SDK creates the wallet.
        const wallet = await pregenerateCantonPrivyUserWallet({
          client: privy,
          user: { email: `${resourceName(`override-${variant}`)}@example.com` },
          delegatedSigner: {
            signerId: signerQuorum.keyQuorumId,
            policyIds: [policyId],
          },
        });
        const hashHex = fixedHashHex(`override-${variant}`);
        const request = () =>
          adapter.rawSign({
            walletId: wallet.walletId,
            authorizationKeyRef: keyRef,
            payloadHex: hashHex,
            idempotencyKey: idempotencyKey(),
            expiresAtMs: Date.now() + 5 * 60_000,
          });
        return { wallet, hashHex, request };
      };

      const allowed = await sign("allow", nowPolicyId);
      const signature = await allowed.request();
      expect(
        verifiesEd25519(
          allowed.wallet.publicKeyDer,
          allowed.hashHex,
          signature.signatureHex,
        ),
      ).toBe(true);

      // Refused as a policy violation (400), not a rate limit or a transport failure.
      const refused = await sign("deny", notYetPolicyId);
      expect(await failureOf(refused.request)).toMatchObject({
        code: "PRIVY_POLICY_DENIED",
        privyStatus: 400,
      });
    },
    TIMEOUT_MS,
  );
});
