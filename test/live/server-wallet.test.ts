/**
 * Live checks of a server wallet (a canton wallet owned by one throwaway authorization key) against a Privy app made for
 * these checks. Needs only PRIVY_APP_ID, PRIVY_APP_SECRET and PRIVY_AUTHORIZATION_KEY. Each test owns its resources:
 * a P-256 key made for the test and discarded, so nothing can sign with, change or export what a test left behind.
 * See support.ts for what is skipped and what is never printed.
 */
import { randomUUID } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  archivePrivyCantonWallet,
  createPrivyCantonSigner,
  exportPrivyCantonKey,
} from "../../src/privy-node.js";
import {
  APP_ID,
  failureOf,
  fixedHashHex,
  idempotencyKey,
  keyOwnedWallet,
  live,
  liveClient,
  resourceName,
  throwawayKey,
  TIMEOUT_MS,
  verifiesEd25519,
} from "./support.js";

describe.skipIf(!live)("live Privy: server wallet", () => {
  it(
    "managed wallet: the adapter's rawSign verifies under the wallet key, and the standalone signer signs a message",
    async () => {
      const privy = liveClient();
      const key = await throwawayKey();
      const { adapter, appKey, wallet } = await keyOwnedWallet(
        privy,
        key,
        "managed",
      );
      expect(wallet.ownerAuthorizationPublicKeyDer).toBe(appKey.publicKeyDer);

      const hashHex = fixedHashHex("managed");
      const signed = await adapter.rawSign({
        walletId: wallet.walletId,
        authorizationKeyRef: appKey.keyRef,
        payloadHex: hashHex,
        idempotencyKey: idempotencyKey(),
        expiresAtMs: Date.now() + 5 * 60_000,
      });
      expect(signed.signatureHex.replace(/^0x/u, "")).toHaveLength(128);
      expect(
        verifiesEd25519(wallet.publicKeyDer, hashHex, signed.signatureHex),
      ).toBe(true);

      // The standalone signer over the same wallet (by id): the SDK verifies its own signature before returning it.
      const message = `cpsdk-live-managed ${resourceName("managed")}`;
      const signer = await createPrivyCantonSigner({
        client: privy,
        authorizationKey: key.privateKey,
        wallet: { walletId: wallet.walletId },
        policy: {
          id: "cpsdk-live-managed",
          authorize: async (intent) =>
            intent.kind === "message"
              ? { allow: true as const, decisionId: randomUUID() }
              : { allow: false as const, reason: "messages only" },
          allowMessage: (text) => text === message,
        },
      });
      expect(signer.kind).toBe("key");
      if (signer.kind !== "key") return;
      expect((await signer.signMessage(message)).length).toBeGreaterThan(0);
    },
    TIMEOUT_MS,
  );

  it(
    "DENY export: Privy refuses a wallet under the SDK's policy with a policy violation, and exports the control",
    async () => {
      const privy = liveClient();
      const key = await throwawayKey();
      const denied = await keyOwnedWallet(privy, key, "deny-export");

      // The control: the same owner key, a policy with the ALLOW rule only (the SDK always adds the DENY rule, so
      // this one is made with the Privy client). It tells a policy refusal from any other (ownership, signature).
      const control = await privy.policies().create({
        version: "1.0",
        name: resourceName("deny-control"),
        chain_type: "canton",
        owner: { public_key: key.publicKeyDer },
        rules: [
          {
            name: "cpsdk-live allow every method",
            method: "*",
            action: "ALLOW",
            conditions: [
              {
                field_source: "system",
                field: "current_unix_timestamp",
                operator: "gt",
                value: "0",
              },
            ],
          },
        ],
      });
      const controlWallet = await denied.adapter.createWallet({
        externalId: resourceName("deny-control"),
        displayName: "cpsdk-live-deny-control",
        ownerAuthorizationPublicKeyDer: denied.appKey.publicKeyDer,
        policyIds: [control.id],
        idempotencyKey: idempotencyKey(),
      });

      // Exports go to a throwaway HPKE recipient nobody keeps: what Privy exports stays unreadable.
      const exportTo = async (walletId: string) =>
        exportPrivyCantonKey({
          client: privy,
          appId: APP_ID,
          authorizationKey: key.privateKey,
          walletId,
          recipient: { publicKeyDer: (await throwawayKey()).publicKeyDer },
        });

      const refusal = await failureOf(() => exportTo(denied.wallet.walletId));
      expect(refusal).toEqual({
        code: "PRIVY_POLICY_DENIED",
        privyStatus: 400,
        privyCode: "policy_violation",
      });
      const exported = await exportTo(controlWallet.walletId);
      expect(exported.walletId).toBe(controlWallet.walletId);
    },
    TIMEOUT_MS,
  );

  it(
    "archive: a key-owned wallet archives on the app secret alone (no signature), and reads back archived",
    async () => {
      const privy = liveClient();
      const key = await throwawayKey();
      const { wallet } = await keyOwnedWallet(privy, key, "archive");

      const archived = await archivePrivyCantonWallet({
        client: privy,
        owner: { authorizationKey: key.privateKey },
        walletId: wallet.walletId,
      });
      expect(archived).toMatchObject({
        walletId: wallet.walletId,
        alreadyArchived: false,
      });
      expect(archived.archivedAtMs).toBeGreaterThan(0);

      const read = await privy
        .wallets()
        .get(wallet.walletId, { include_archived: true });
      expect(read.archived_at).toBeTruthy();

      // Idempotent: a second call asks Privy for nothing.
      expect(
        await archivePrivyCantonWallet({
          client: privy,
          owner: { authorizationKey: key.privateKey },
          walletId: wallet.walletId,
        }),
      ).toMatchObject({ alreadyArchived: true });
    },
    TIMEOUT_MS,
  );
});
