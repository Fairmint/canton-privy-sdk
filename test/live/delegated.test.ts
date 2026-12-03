/**
 * Live check of a delegated wallet's `override_policy_ids` against a Privy app made for these checks. Needs only
 * PRIVY_APP_SECRET and PRIVY_AUTHORIZATION_KEY (the app id comes from config.json): the users are new, with `example.com` emails nobody can
 * sign in with, so no login (and no access token) is involved. The signer is a key quorum of a key made for the test and
 * discarded. See support.ts for what is skipped and what is never printed.
 */
import { describe, expect, it } from "vitest";

import {
  createPrivyCantonPolicy,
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
  throwawayKey,
  TIMEOUT_MS,
  verifiesEd25519,
} from "./support.js";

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
      const notYet = await createPrivyCantonPolicy({
        client: privy,
        name: resourceName("override-deny"),
        owner: { publicKeyDer: key.publicKeyDer },
        validFromMs: Date.now() + 30 * 24 * 60 * 60_000,
      });
      const now = await createPrivyCantonPolicy({
        client: privy,
        name: resourceName("override-allow"),
        owner: { publicKeyDer: key.publicKeyDer },
      });
      const adapter = privyServerWallets(privy, {
        authorizationKey: key.privateKey,
      });
      if (!adapter.appAuthorizationKey) {
        throw new Error("privyServerWallets lacks appAuthorizationKey");
      }
      const { keyRef } = await adapter.appAuthorizationKey({});

      const sign = async (variant: "allow" | "deny", policyId: string) => {
        // A new user and its wallet (Privy refuses `wallets` on user creation; the SDK creates the wallet owned by
        // the user), with the signer quorum as additional signer under the override policy.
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

      const allowed = await sign("allow", now.policyId);
      const signature = await allowed.request();
      expect(
        verifiesEd25519(
          allowed.wallet.publicKeyDer,
          allowed.hashHex,
          signature.signatureHex,
        ),
      ).toBe(true);

      // Refused as a policy violation (400), not a rate limit or a transport failure.
      const refused = await sign("deny", notYet.policyId);
      expect(await failureOf(refused.request)).toMatchObject({
        code: "PRIVY_POLICY_DENIED",
        privyStatus: 400,
      });
    },
    TIMEOUT_MS,
  );
});
