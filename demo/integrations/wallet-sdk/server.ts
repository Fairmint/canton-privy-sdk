/**
 * The wallet-sdk path, app server half: DA's wallet-sdk (`@canton-network/wallet-sdk` 1.7.0) reads the party's tokens
 * and builds each command, and never signs or submits. The page submits every command through its own CIP-0103
 * provider (`wallet.ts`), so the user's Privy wallet signs it after the user approved it.
 *
 * Why a server: DA's `SDK.create` reads the participant as a participant user (`/v2/authenticated-user`, a bearer
 * token), which a CIP-0103 provider in the page cannot do. Browser-safe all the same: the static build runs this file
 * in the page as a stand-in for the app server.
 */
import { verifySignedTxHash } from "@canton-network/core-signing-lib";
import { SDK } from "@canton-network/wallet-sdk";
import { Decimal } from "decimal.js";

import type {
  ChallengeTaker,
  OwnershipChallenge,
  OwnershipVerdict,
} from "../../server/ownershipChallenges.js";
import type { TokenWalletSnapshot } from "../tokenWallet.js";

/** One command and its disclosed contracts, in the shape CIP-0103's `prepareExecuteAndWait` takes. */
export interface BuiltCommand {
  readonly commands: readonly [Record<string, unknown>];
  readonly disclosedContracts: readonly Record<string, unknown>[];
}

/** What the page asks the app server to build. */
export type WalletSdkAction =
  | {
      readonly kind: "transfer";
      readonly sender: string;
      readonly receiver: string;
      readonly amount: string;
      readonly memo: string;
    }
  | {
      readonly kind: "accept" | "withdraw" | "reject";
      readonly transferInstructionCid: string;
    }
  | { readonly kind: "acceptMint"; readonly cid: string };

/** The proof the page sends: the signed text, its signature and the party's key, as the provider gave them. */
export interface WalletSdkOwnershipProof {
  readonly partyId: string;
  readonly message: string;
  /** Base64 (or `0x` hex) Ed25519 signature over the message's UTF-8 bytes. */
  readonly signature: string;
  /** The party's Ed25519 key, base64 (raw 32 bytes, or DER: the last 32 bytes are the key). */
  readonly publicKey: string;
}

/** The app server's API, as the page reaches it (HTTP on the local server, direct calls in the static build). */
export interface WalletSdkAppApi {
  state(partyId: string): Promise<TokenWalletSnapshot>;
  build(action: WalletSdkAction): Promise<BuiltCommand>;
  ownershipChallenge(partyId: string): Promise<OwnershipChallenge>;
  verifyOwnership(
    nonce: string,
    proof: WalletSdkOwnershipProof,
  ): Promise<OwnershipVerdict>;
}

/** The DEMO instrument's id at the registrar. */
const INSTRUMENT_ID = "DEMO";
/** DA Utility Registry's mint offer: wallet-sdk has no call for it, so the template id is written here. */
const MINT_OFFER_TEMPLATE =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";

/**
 * The ownership message this path signs. wallet-sdk has no ownership proof, so the format is the app's own: every
 * challenge field and the party, one per line, so the verifier rebuilds it exactly.
 */
export function walletSdkOwnershipMessage(
  challenge: OwnershipChallenge,
  partyId: string,
): string {
  return [
    `Sign in to ${challenge.domain} as the Canton party below. This is not a transaction.`,
    `Party: ${partyId}`,
    ...(challenge.network !== undefined
      ? [`Network: ${challenge.network}`]
      : []),
    `Nonce: ${challenge.nonce}`,
    `Issued At: ${challenge.issuedAt}`,
    `Expiration Time: ${challenge.expiresAt}`,
  ].join("\n");
}

export function createWalletSdkAppServer(options: {
  readonly participantUrl: string;
  /** The registrar's CIP-56 registry URL. */
  readonly registryUrl: string;
  readonly synchronizerId: string;
  /** The participant user's access token (a real app gets one from its identity provider). */
  readonly participantToken: string;
  readonly challenges: ChallengeTaker;
  readonly now?: () => number;
}): Omit<WalletSdkAppApi, "ownershipChallenge"> {
  const { registryUrl } = options;
  const now = options.now ?? Date.now;
  const auth = { method: "static", token: options.participantToken } as const;
  const create = () =>
    SDK.create({
      // `ledgerClientUrl` + `auth` builds DA's `LedgerProvider` with an `AuthTokenProvider`. (Passing
      // `ledgerProvider: new LedgerProvider(...)` does not type-check under `moduleResolution: "Bundler"` unless
      // SDK.create's ledger type parameter is spelled out.)
      ledgerClientUrl: options.participantUrl,
      auth,
      synchronizerId: options.synchronizerId,
      logAdapter: "console",
      token: { registries: [registryUrl], auth, registryAuth: "none" },
    });
  let sdk: ReturnType<typeof create> | null = null;
  const ready = () => {
    // Created on first use; a failed creation (participant or registry unreachable) is retried on the next call.
    sdk ??= create().catch((error: unknown) => {
      sdk = null;
      throw error;
    });
    return sdk;
  };

  return {
    async state(partyId) {
      const wallet = await ready();
      const holdings = await wallet.token.v1.utxos.list({ partyId });
      // No balance call: the unlocked amount is summed here (`list` leaves locked holdings out by default).
      const unlocked = holdings
        .filter((h) => h.interfaceViewValue.instrumentId.id === INSTRUMENT_ID)
        .reduce(
          (sum, h) => sum.plus(h.interfaceViewValue.amount),
          new Decimal(0),
        );
      // `pending` returns every transfer instruction the party sees: split into incoming and outgoing here.
      const pending = await wallet.token.v1.transfer.pending(partyId);
      const incoming = [];
      const outgoing = [];
      for (const { contractId, interfaceViewValue } of pending) {
        const { sender, receiver, amount, meta } = interfaceViewValue.transfer;
        if (receiver === partyId) {
          incoming.push({ contractId, sender, amount });
        } else if (sender === partyId) {
          // DA writes the reason key even without a memo (as "").
          const memo = meta.values["splice.lfdecentralizedtrust.org/reason"];
          outgoing.push({
            contractId,
            receiver,
            amount,
            ...(memo ? { memo } : {}),
          });
        }
      }
      // DA Utility Registry mint offers: no wallet-sdk call, so an ACS read by template, and a trust check on the
      // registrar (only the instrument admin's own offers are listed). `raw` is the uncached reader the token
      // namespace uses too (the cached one follows `/v2/updates`).
      const { admin } = await wallet.token.find(INSTRUMENT_ID, registryUrl);
      const offers = await wallet.ledger.acsReader.raw.read({
        parties: [partyId],
        filterByParty: true,
        templateIds: [MINT_OFFER_TEMPLATE],
      });
      const mintOffers = offers.flatMap((entry) => {
        const contract =
          entry.contractEntry && "JsActiveContract" in entry.contractEntry
            ? entry.contractEntry.JsActiveContract.createdEvent
            : null;
        const offer = contract?.createArgument as {
          readonly provider?: string;
          readonly mint?: {
            readonly holder: string;
            readonly amount: string;
            readonly instrumentId: {
              readonly admin: string;
              readonly id: string;
            };
          };
        } | null;
        const mint = offer?.mint;
        return contract &&
          mint &&
          offer.provider === admin &&
          mint.holder === partyId &&
          mint.instrumentId.admin === admin &&
          mint.instrumentId.id === INSTRUMENT_ID
          ? [{ contractId: contract.contractId, amount: mint.amount }]
          : [];
      });
      return {
        unlocked: unlocked.toFixed(10),
        holdings: holdings.length,
        mintOffers,
        incoming,
        outgoing,
      };
    },

    async build(action) {
      const wallet = await ready();
      switch (action.kind) {
        case "transfer":
          return built(
            await wallet.token.v1.transfer.create({
              sender: action.sender,
              recipient: action.receiver,
              amount: action.amount,
              instrumentId: INSTRUMENT_ID,
              registryUrl,
              memo: action.memo,
            }),
          );
        case "accept":
        case "withdraw":
        case "reject":
          return built(
            await wallet.token.v1.transfer[action.kind]({
              transferInstructionCid: action.transferInstructionCid,
              registryUrl,
            }),
          );
        case "acceptMint":
          return acceptMintOffer(action.cid);
      }
    },

    async verifyOwnership(nonce, proof) {
      const fail = (reason: string, message: string): OwnershipVerdict => ({
        verified: false,
        verifiedBy: "server",
        reason,
        message,
      });
      const issued = options.challenges.take(nonce);
      if (!issued) {
        return fail(
          "unknown-challenge",
          "The challenge is unknown, already used or expired.",
        );
      }
      // A real app also checks here that `issued.partyId` belongs to the signed-in user.
      const { challenge, partyId } = issued;
      if (
        proof.partyId !== partyId ||
        proof.message !== walletSdkOwnershipMessage(challenge, partyId)
      ) {
        return fail(
          "message-mismatch",
          "The signed text is not the issued challenge for this party.",
        );
      }
      if (now() >= Date.parse(challenge.expiresAt)) {
        return fail("expired", "The challenge has expired.");
      }
      let rawKey: string;
      let signature: string;
      try {
        rawKey = bytesToBase64(base64ToBytes(proof.publicKey).slice(-32));
        signature = proof.signature.startsWith("0x")
          ? bytesToBase64(hexToBytes(proof.signature.slice(2)))
          : proof.signature;
      } catch {
        return fail("malformed-proof", "The key or signature is malformed.");
      }
      const fingerprint = await SDK.createOffline({
        logAdapter: "console",
      }).keys.fingerprint(rawKey);
      if (fingerprint !== partyId.slice(partyId.indexOf("::") + 2)) {
        return fail(
          "key-not-bound-to-party",
          "The key's Canton fingerprint is not the party's namespace.",
        );
      }
      let verified = false;
      try {
        verified = verifySignedTxHash(
          bytesToBase64(new TextEncoder().encode(proof.message)),
          rawKey,
          signature,
        );
      } catch {
        verified = false;
      }
      return verified
        ? { verified: true, verifiedBy: "server", partyId }
        : fail(
            "bad-signature",
            "The signature does not verify against the key.",
          );
    },
  };

  /**
   * DA Utility Registry's `MintOffer_Accept`: wallet-sdk has no call for it, so the Utilities API choice context is
   * fetched and the command written here.
   */
  async function acceptMintOffer(contractId: string): Promise<BuiltCommand> {
    const base = new URL(registryUrl).origin;
    const response = await fetch(
      `${base}/api/utilities/v0/registry/mint/v0/offer/${encodeURIComponent(contractId)}/choice-contexts/accept`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ excludeDebugFields: true }),
      },
    );
    if (!response.ok) {
      throw new Error(
        `The registry refused the mint offer's choice context (${String(response.status)}).`,
      );
    }
    const context = (await response.json()) as {
      readonly choiceContextData: Record<string, unknown>;
      readonly disclosedContracts: readonly Record<string, unknown>[];
    };
    return {
      commands: [
        {
          ExerciseCommand: {
            templateId: MINT_OFFER_TEMPLATE,
            contractId,
            choice: "MintOffer_Accept",
            choiceArgument: {
              extraArgs: {
                context: context.choiceContextData,
                meta: { values: {} },
              },
            },
          },
        },
      ],
      disclosedContracts: context.disclosedContracts,
    };
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** wallet-sdk's `[command, disclosedContracts]` as CIP-0103 params. */
function built(prepared: readonly [unknown, readonly unknown[]]): BuiltCommand {
  const [command, disclosedContracts] = prepared;
  if (!isRecord(command)) throw new Error("wallet-sdk built no command.");
  return {
    commands: [command],
    disclosedContracts: disclosedContracts.filter(isRecord),
  };
}

function base64ToBytes(value: string): Uint8Array {
  return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
}

function bytesToBase64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes));
}

function hexToBytes(hex: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})+$/iu.test(hex)) throw new Error("Not hex.");
  return Uint8Array.from(hex.match(/../gu) ?? [], (pair) =>
    Number.parseInt(pair, 16),
  );
}
