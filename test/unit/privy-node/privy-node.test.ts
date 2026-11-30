/**
 * The ready-made Privy adapter (`/privy-node`) against a fake Privy HTTP API: a real `PrivyClient` from
 * `@privy-io/node` whose `fetch` is the fake, so the requests, the authorization signatures and Privy's own error
 * handling are the real ones. The adapter itself is not mocked.
 */
import type { ServerWalletConfig } from "../../../src/server/managed/types.js";
import { createPublicKey, verify } from "node:crypto";

import { Chacha20Poly1305 } from "@hpke/chacha20poly1305";
import { CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";

import {
  PrivyClient,
  formatRequestForAuthorizationSignature,
  generateP256KeyPair,
  type IntentResponse,
  type KeyQuorum,
  type Wallet,
} from "@privy-io/node";
import { describe, expect, it, vi } from "vitest";

import {
  CantonPrivyError,
  deriveCantonPrivyStableId,
  type Cip103Account,
  type Cip103Command,
} from "../../../src/index.js";
import {
  createPrivyNodeServerWalletAdapter,
  createPrivyNodeOrganizationQuorum,
  privyNodeAuthorizationKey,
  type PrivyNodeClient,
} from "../../../src/privy-node.js";
import {
  TOKEN_WALLET_ACTIONS,
  allowChoices,
  createInMemoryCantonPrivyReplayStore,
  type CantonPrivyServerErrorEvent,
  type CantonPrivyOrganizationStatus,
  type CantonPrivyOrganizationTicket,
  type CantonPrivyServerWalletAdapter,
} from "../../../src/server.js";
import {
  approveCantonPrivyOrganizationParty,
  proposeCantonPrivyOrganizationParty,
} from "../../../src/server/organization/party.js";
import {
  approveCantonPrivyOrganizationTransaction,
  proposeCantonPrivyOrganizationTransaction,
  rejectCantonPrivyOrganizationTransaction,
  resumeCantonPrivyOrganizationTransaction,
} from "../../../src/server/organization/transaction.js";
import { createCantonPrivyProvider } from "../../../src/server/managed/provider.js";
import { onboardCantonPrivyParty } from "../../../src/server/managed/onboarding.js";
import { createCantonPrivyOrganizationWallet } from "../../../src/server/organization/wallet.js";
import {
  approveCantonPrivyOrganizationSigners,
  proposeCantonPrivyOrganizationSigners,
  resumeCantonPrivyOrganizationSigners,
} from "../../../src/server/organization/signers.js";
import {
  AUDIENCE,
  SECRET,
  SYNCHRONIZER,
  allowAllPolicy,
  createEd25519Key,
  createTestBackend,
  createTestLedger,
  createTestPartyLedger,
  fromHex,
  managedWallet,
  toHex,
  type TestAuth,
  type TestKey,
  backendFor,
  NETWORK_ID,
} from "../../support/index.js";
import { privyCantonPublicKeyToDer } from "../../../src/core/privy-keys.js";

const APP_ID = "test-app";
const APP_SECRET = "privy-app-secret-0123456789abcdef-never-logged";
const API_URL = "https://privy.test";
const BASIC = `Basic ${btoa(`${APP_ID}:${APP_SECRET}`)}`;
const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";

function mintOfferCommand(): Cip103Command {
  return {
    ExerciseCommand: {
      templateId: MINT_OFFER,
      contractId: "00d1",
      choice: "MintOffer_Accept",
      choiceArgument: {
        extraArgs: { context: { values: {} }, meta: { values: {} } },
      },
    },
  };
}

interface RecordedRequest {
  readonly method: string;
  readonly url: string;
  readonly path: string;
  readonly search: URLSearchParams;
  readonly headers: Headers;
  readonly body: Record<string, unknown> | undefined;
}

type Override = (request: RecordedRequest) => Response | undefined;

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

/**
 * Privy's wallet API in memory. Wallets are created for `key` (the Ed25519 key Privy would generate), owned by a new
 * key quorum of the requested owner key, or by an existing key quorum (`owner_id`). Raw signing and intent approvals
 * check the requests' authorization signatures against the owner quorum's members: its keys, and its users' signing
 * keys, which `/v1/wallets/authenticate` hands out (HPKE-encrypted, as Privy does) for a user's JWT.
 */
function createFakePrivyApi(key: TestKey) {
  const requests: RecordedRequest[] = [];
  const wallets: Wallet[] = [];
  const quorums = new Map<string, KeyQuorum>();
  const policies = new Map<string, Record<string, unknown>>();
  const intents = new Map<string, FakeIntent>();
  const users = new Map<string, FakeUser>();
  const byIdempotencyKey = new Map<string, Wallet>();
  const policyByIdempotencyKey = new Map<string, Record<string, unknown>>();
  const state: {
    override?: Override;
    signWith: TestKey;
    /** Rewrites every intent Privy answers with (a malformed or unexpected answer). */
    transformIntent?: (intent: Record<string, unknown>) => unknown;
    /** Replaces Privy's answer after the request took effect (a write that succeeded, then a failed response). */
    replaceResponse?: (request: RecordedRequest) => Response | undefined;
    /** How many intents one page of `GET /v1/intents` holds. */
    pageSize: number;
  } = { signWith: key, pageSize: 100 };
  let ids = 0;

  /**
   * Privy honoured 72 hours and refused 7 days on DevNet, so its cap lies above 72 hours; the fake refuses anything
   * more than a minute past 72 hours from now.
   */
  const expiryBeyondCap = (expiry: string | null) =>
    expiry !== null && Number(expiry) > Date.now() + 72 * 60 * 60_000 + 60_000;
  const memberKeys = (quorum: KeyQuorum) => [
    ...quorum.authorization_keys.map(({ public_key }) => ({
      member: `key:${public_key}`,
      publicKey: public_key,
    })),
    ...(quorum.user_ids ?? []).flatMap((userId) => {
      const user = users.get(userId);
      return user ? [{ member: userId, publicKey: user.publicKey }] : [];
    }),
  ];
  /** The quorum members whose key made one of the comma-separated signatures over `payload`. */
  const signersOf = (
    quorum: KeyQuorum,
    payload: Uint8Array,
    header: string,
  ): Set<string> =>
    new Set(
      header
        .split(",")
        .filter(Boolean)
        .flatMap((signature) =>
          memberKeys(quorum)
            .filter(({ publicKey }) => verifies(publicKey, payload, signature))
            .map(({ member }) => member),
        ),
    );
  const ownerOf = (walletId: string) => {
    const wallet = wallets.find((candidate) => candidate.id === walletId);
    const quorum = wallet ? quorums.get(wallet.owner_id ?? "") : undefined;
    return wallet && quorum ? { wallet, quorum } : undefined;
  };
  /** The quorum that must approve an intent: the wallet's owner, or the key quorum an update changes. */
  const approverOf = (intent: FakeIntent): KeyQuorum | undefined =>
    intent.kind === "KEY_QUORUM"
      ? quorums.get(intent.walletId)
      : ownerOf(intent.walletId)?.quorum;
  const intentView = (intent: FakeIntent): unknown => {
    if (intent.status === "pending" && Date.now() >= intent.expiresAt) {
      intent.status = "expired";
    }
    const quorum = approverOf(intent);
    const threshold = quorum?.authorization_threshold ?? 1;
    const signedAt = (member: string) =>
      intent.signers.has(member) ? 1_700_000_000_500 : null;
    const quorumUsers = quorum?.user_ids ?? [];
    // A signer the current quorum no longer names (removed after signing, or forced by a test) is still listed, verbatim.
    const formerSigners = [...intent.signers].filter(
      (member) => !member.startsWith("key:") && !quorumUsers.includes(member),
    );
    const view: Record<string, unknown> = {
      intent_id: intent.id,
      intent_type: intent.kind ?? "RAW_SIGN",
      resource_id: intent.walletId,
      status: intent.status,
      created_at: 1_700_000_000_000,
      created_by_display_name: "app",
      custom_expiry: intent.customExpiry,
      expires_at: intent.expiresAt,
      request_details: {
        method: intent.kind === "KEY_QUORUM" ? "PATCH" : "POST",
        url: intent.url,
        body: intent.body,
      },
      // As Privy answered on DevNet (30 November 2026, every executed and pending intent read): one entry for the owner
      // quorum, { threshold, members, display_name }, with no threshold_met and no key_quorum_id; each user member
      // { type, user_id, signed_at }, its user_id WITHOUT did:privy: (the quorum's user_ids carry it) and signed_at a
      // number once signed, null before. Key members (never seen live) keep the same signed_at.
      authorization_details: [
        {
          threshold,
          members: [
            ...quorumUsers.map((userId) => ({
              type: "user",
              user_id: userId.replace(/^did:privy:/u, ""),
              signed_at: signedAt(userId),
            })),
            ...formerSigners.map((userId) => ({
              type: "user",
              user_id: userId,
              signed_at: 1_700_000_000_400,
            })),
            ...(quorum?.authorization_keys ?? []).map(({ public_key }) => ({
              type: "key",
              public_key,
              signed_at: signedAt(`key:${public_key}`),
            })),
          ],
          display_name: quorum?.display_name ?? null,
        },
      ],
      // Privy's policy refused the signature: the intent failed, its action answered 400 (seen live on DevNet).
      ...(intent.status === "failed" && intent.failedStatusCode !== undefined
        ? {
            action_result: {
              status_code: intent.failedStatusCode,
              executed_at: 1_700_000_000_600,
            },
          }
        : {}),
      ...(intent.signatureHex !== undefined
        ? {
            action_result: {
              status_code: 200,
              executed_at: 1_700_000_000_600,
              authorized_by_display_name: "Acme",
              authorized_by_id: quorum?.id ?? "",
              response_body: {
                method: "raw_sign",
                data: { encoding: "hex", signature: intent.signatureHex },
              },
            },
          }
        : {}),
      ...(intent.kind === "KEY_QUORUM" && intent.status === "executed"
        ? {
            action_result: {
              status_code: 200,
              executed_at: 1_700_000_000_600,
              authorized_by_id: quorum?.id ?? "",
            },
            current_resource_data: quorum,
          }
        : {}),
    };
    return state.transformIntent ? state.transformIntent(view) : view;
  };

  const fetch = async (
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> => {
    const response = await respond(input, init);
    const request = requests.at(-1);
    return (request && state.replaceResponse?.(request)) ?? response;
  };

  const respond = async (
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> => {
    const url = String(input instanceof Request ? input.url : input);
    const parsed = new URL(url);
    const headers = new Headers(init?.headers as HeadersInit | undefined);
    const body =
      typeof init?.body === "string"
        ? (JSON.parse(init.body) as Record<string, unknown>)
        : undefined;
    const request: RecordedRequest = {
      method: init?.method ?? "GET",
      url,
      path: parsed.pathname,
      search: parsed.searchParams,
      headers,
      body,
    };
    requests.push(request);
    if (
      headers.get("authorization") !== BASIC ||
      headers.get("privy-app-id") !== APP_ID
    ) {
      return json(401, { error: "Invalid app credentials" });
    }
    const overridden = state.override?.(request);
    if (overridden) return overridden;

    if (request.method === "GET" && request.path === "/v1/wallets") {
      const externalId = request.search.get("external_id");
      // Privy's default: archived wallets are hidden unless include_archived=true.
      const includeArchived = request.search.get("include_archived") === "true";
      return json(200, {
        data: wallets.filter(
          (wallet) =>
            wallet.external_id === externalId &&
            (includeArchived || wallet.archived_at == null),
        ),
        next_cursor: null,
      });
    }
    if (request.method === "POST" && request.path === "/v1/wallets") {
      const idempotencyKey = headers.get("privy-idempotency-key") ?? "";
      const existing = byIdempotencyKey.get(idempotencyKey);
      if (existing) return json(200, existing);
      const owner = body?.owner as { public_key?: unknown } | undefined;
      const ownerId = body?.owner_id;
      const signers = body?.additional_signers ?? [];
      if (
        body?.chain_type !== "canton" ||
        (owner === undefined) === (ownerId === undefined) ||
        (owner !== undefined && typeof owner.public_key !== "string") ||
        (ownerId !== undefined &&
          (typeof ownerId !== "string" || !quorums.has(ownerId))) ||
        !Array.isArray(signers) ||
        !Array.isArray(body.policy_ids) ||
        typeof body.external_id !== "string" ||
        !idempotencyKey
      ) {
        return json(400, { error: "Invalid wallet request" });
      }
      ids += 1;
      let quorumId: string;
      if (typeof ownerId === "string") {
        quorumId = ownerId;
      } else {
        quorumId = `quorum-${ids}`;
        quorums.set(quorumId, {
          id: quorumId,
          authorization_keys: [
            { public_key: owner?.public_key as string, display_name: null },
          ],
          authorization_threshold: 1,
          display_name: null,
          user_ids: null,
        });
      }
      const wallet: Wallet = {
        id: `wallet-${ids}`,
        address: key.address,
        chain_type: "canton",
        created_at: 1_700_000_000_000,
        exported_at: null,
        imported_at: null,
        owner_id: quorumId,
        policy_ids: body.policy_ids as string[],
        additional_signers: (signers as { signer_id: string }[]).map(
          ({ signer_id }) => ({ signer_id, override_policy_ids: [] }),
        ),
        external_id: body.external_id,
        public_key: key.privyPublicKey,
        ...(typeof body.display_name === "string"
          ? { display_name: body.display_name }
          : {}),
      };
      wallets.push(wallet);
      byIdempotencyKey.set(idempotencyKey, wallet);
      return json(200, wallet);
    }
    if (request.method === "POST" && request.path === "/v1/key_quorums") {
      const userIds = body?.user_ids;
      const publicKeys = body?.public_keys ?? [];
      const threshold = body?.authorization_threshold;
      const displayName = body?.display_name;
      if (
        !Array.isArray(userIds) ||
        !Array.isArray(publicKeys) ||
        typeof threshold !== "number" ||
        threshold < 1 ||
        threshold > userIds.length + publicKeys.length ||
        (displayName !== undefined &&
          (typeof displayName !== "string" || displayName.length > 50))
      ) {
        return json(400, { error: "Invalid key quorum request" });
      }
      // As Privy does (seen live by apiv2): a create identical to an earlier one answers the earlier quorum.
      const sameMembers = (a: readonly string[], b: readonly string[]) =>
        a.length === b.length && a.every((entry) => b.includes(entry));
      const earlier = [...quorums.values()].find(
        (candidate) =>
          candidate.authorization_threshold === threshold &&
          candidate.display_name ===
            ((displayName as string | undefined) ?? null) &&
          sameMembers(candidate.user_ids ?? [], userIds as string[]) &&
          sameMembers(
            candidate.authorization_keys.map(({ public_key }) => public_key),
            publicKeys as string[],
          ),
      );
      if (earlier) return json(200, earlier);
      ids += 1;
      const quorum: KeyQuorum = {
        id: `kq-${ids}`,
        authorization_keys: (publicKeys as string[]).map((public_key) => ({
          public_key,
          display_name: null,
        })),
        authorization_threshold: threshold,
        display_name: (displayName as string | undefined) ?? null,
        user_ids: userIds as string[],
      };
      quorums.set(quorum.id, quorum);
      return json(200, quorum);
    }
    if (request.method === "POST" && request.path === "/v1/policies") {
      const idempotencyKey = headers.get("privy-idempotency-key") ?? "";
      const existing = policyByIdempotencyKey.get(idempotencyKey);
      if (existing) return json(200, existing);
      const rules = body?.rules;
      if (
        body?.chain_type !== "canton" ||
        typeof body.owner_id !== "string" ||
        !quorums.has(body.owner_id) ||
        // Privy's limits: a policy name of at most 100 characters, a rule name of at most 50 (54 was refused live).
        typeof body.name !== "string" ||
        body.name.length > 100 ||
        !Array.isArray(rules) ||
        !rules.every(
          (rule: unknown) =>
            typeof (rule as { name?: unknown }).name === "string" &&
            (rule as { name: string }).name.length <= 50,
        )
      ) {
        return json(400, { error: "Invalid policy request" });
      }
      ids += 1;
      const policy = {
        ...body,
        id: `policy-${ids}`,
        created_at: 1_700_000_000_000,
      };
      policies.set(policy.id, policy);
      if (idempotencyKey) policyByIdempotencyKey.set(idempotencyKey, policy);
      return json(200, policy);
    }
    const quorumMatch = /^\/v1\/key_quorums\/([^/]+)$/u.exec(request.path);
    if (request.method === "GET" && quorumMatch) {
      const quorum = quorums.get(decodeURIComponent(quorumMatch[1] ?? ""));
      return quorum ? json(200, quorum) : json(404, { error: "Not found" });
    }
    if (
      request.method === "POST" &&
      request.path === "/v1/wallets/authenticate"
    ) {
      const user = [...users.values()].find(
        (candidate) => candidate.jwt === body?.user_jwt,
      );
      if (!user || typeof body?.recipient_public_key !== "string") {
        return json(401, { error: "Invalid JWT" });
      }
      const encrypted = await hpkeSeal(
        body.recipient_public_key,
        user.privateKey,
      );
      return json(200, {
        encrypted_authorization_key: {
          encryption_type: "HPKE",
          encapsulated_key: encrypted.encapsulatedKey,
          ciphertext: encrypted.ciphertext,
        },
        expires_at: Date.now() + 60 * 60_000,
        wallets: [],
      });
    }
    const signMatch = /^\/v1\/wallets\/([^/]+)\/raw_sign$/u.exec(request.path);
    if (request.method === "POST" && signMatch) {
      const owned = ownerOf(decodeURIComponent(signMatch[1] ?? ""));
      if (!owned) return json(404, { error: "Not found" });
      const payload = formatRequestForAuthorizationSignature({
        version: 1,
        method: "POST",
        url,
        body,
        headers: {
          "privy-app-id": APP_ID,
          ...(headers.get("privy-idempotency-key")
            ? {
                "privy-idempotency-key": headers.get("privy-idempotency-key")!,
              }
            : {}),
          ...(headers.get("privy-request-expiry")
            ? { "privy-request-expiry": headers.get("privy-request-expiry")! }
            : {}),
        },
      });
      const signers = signersOf(
        owned.quorum,
        payload,
        headers.get("privy-authorization-signature") ?? "",
      );
      if (signers.size < (owned.quorum.authorization_threshold ?? 1)) {
        return json(401, { error: "Invalid signature" });
      }
      const hash = (body?.params as { hash?: string } | undefined)?.hash ?? "";
      const signed = await state.signWith.sign(fromHex(hash.slice(2)));
      return json(200, {
        method: "raw_sign",
        data: { encoding: "hex", signature: `0x${toHex(signed)}` },
      });
    }
    const intentSignMatch = /^\/v1\/intents\/wallets\/([^/]+)\/raw_sign$/u.exec(
      request.path,
    );
    if (request.method === "POST" && intentSignMatch) {
      const walletId = decodeURIComponent(intentSignMatch[1] ?? "");
      if (!ownerOf(walletId)) return json(404, { error: "Not found" });
      const hash = (body?.params as { hash?: unknown } | undefined)?.hash;
      if (typeof hash !== "string") {
        return json(400, { error: "Invalid raw sign request" });
      }
      const expiry = headers.get("privy-request-expiry");
      if (expiryBeyondCap(expiry)) {
        return json(400, { error: "Invalid request expiry" });
      }
      ids += 1;
      const intent: FakeIntent = {
        id: `intent-${ids}`,
        walletId,
        url: `${API_URL}/v1/wallets/${walletId}/raw_sign`,
        body: { params: { hash } },
        status: "pending",
        customExpiry: expiry !== null,
        expiresAt: expiry !== null ? Number(expiry) : Date.now() + 60 * 60_000,
        signers: new Set(),
      };
      intents.set(intent.id, intent);
      return json(200, intentView(intent));
    }
    const quorumIntentMatch = /^\/v1\/intents\/key_quorums\/([^/]+)$/u.exec(
      request.path,
    );
    if (request.method === "PATCH" && quorumIntentMatch) {
      const quorumId = decodeURIComponent(quorumIntentMatch[1] ?? "");
      if (!quorums.has(quorumId)) return json(404, { error: "Not found" });
      const expiry = headers.get("privy-request-expiry");
      if (expiryBeyondCap(expiry)) {
        return json(400, { error: "Invalid request expiry" });
      }
      ids += 1;
      const intent: FakeIntent = {
        id: `intent-${ids}`,
        kind: "KEY_QUORUM",
        walletId: quorumId,
        url: `${API_URL}/v1/key_quorums/${quorumId}`,
        body: body ?? {},
        status: "pending",
        customExpiry: expiry !== null,
        expiresAt: expiry !== null ? Number(expiry) : Date.now() + 60 * 60_000,
        signers: new Set(),
      };
      intents.set(intent.id, intent);
      return json(200, intentView(intent));
    }
    if (request.method === "GET" && request.path === "/v1/intents") {
      const resourceId = request.search.get("resource_id");
      const status = request.search.get("status");
      const intentType = request.search.get("intent_type");
      const matching = [...intents.values()]
        .map((intent) => {
          intentView(intent); // expires it if due
          return intent;
        })
        .filter(
          (intent) =>
            (resourceId === null || intent.walletId === resourceId) &&
            (status === null || intent.status === status) &&
            (intentType === null || (intent.kind ?? "RAW_SIGN") === intentType),
        );
      const start = Number(request.search.get("cursor") ?? "0");
      const page = matching.slice(start, start + state.pageSize);
      const next = start + state.pageSize;
      return json(200, {
        data: page.map(intentView),
        next_cursor: next < matching.length ? String(next) : null,
      });
    }
    const intentMatch = /^\/v1\/intents\/([^/]+)(\/authorize|\/reject)?$/u.exec(
      request.path,
    );
    if (intentMatch) {
      const intent = intents.get(decodeURIComponent(intentMatch[1] ?? ""));
      if (!intent) return json(404, { error: "Not found" });
      intentView(intent); // expires it if due
      if (request.method === "GET" && intentMatch[2] === undefined) {
        return json(200, intentView(intent));
      }
      if (request.method === "POST" && intentMatch[2] === "/reject") {
        // As on DevNet: a reject without a JSON body is 415 (@privy-io/node 0.42 sends none unless given one).
        if (
          !headers.get("content-type")?.startsWith("application/json") ||
          body === undefined
        ) {
          return json(415, { error: "Unsupported media type" });
        }
        if (intent.status !== "pending") {
          return json(400, { error: "Intent is not pending" });
        }
        intent.status = "rejected";
        return json(200, intentView(intent));
      }
      if (request.method === "POST" && intentMatch[2] === "/authorize") {
        if (intent.status !== "pending") {
          return json(400, { error: "Intent is not pending" });
        }
        const approver = approverOf(intent);
        if (
          !approver ||
          typeof body?.signature !== "string" ||
          typeof body.timestamp !== "number"
        ) {
          return json(400, { error: "Invalid authorization" });
        }
        const payload = formatRequestForAuthorizationSignature({
          version: 1,
          method: intent.kind === "KEY_QUORUM" ? "PATCH" : "POST",
          url: intent.url,
          body: intent.body,
          timestamp: body.timestamp,
          intent_id: intent.id,
          headers: {
            "privy-app-id": APP_ID,
            ...(intent.customExpiry
              ? { "privy-request-expiry": String(intent.expiresAt) }
              : {}),
          },
        });
        const signers = signersOf(approver, payload, body.signature);
        if (signers.size !== 1) {
          // As on DevNet: a known user who is not (or no longer) a member of the current quorum is refused with 400.
          const outsider = [...users.values()].some((user) =>
            verifies(user.publicKey, payload, body.signature as string),
          );
          return outsider
            ? json(400, { error: "Signer is not a member of the key quorum" })
            : json(401, { error: "Invalid signature" });
        }
        for (const signer of signers) intent.signers.add(signer);
        if (intent.signers.size >= (approver.authorization_threshold ?? 1)) {
          intent.status = "executed";
          if (intent.kind === "KEY_QUORUM") {
            // Privy's PATCH: each field the body carries replaces the quorum's.
            const update = intent.body;
            if (Array.isArray(update.user_ids)) {
              approver.user_ids = update.user_ids as string[];
            }
            if (Array.isArray(update.public_keys)) {
              approver.authorization_keys = (
                update.public_keys as string[]
              ).map((public_key) => ({ public_key, display_name: null }));
            }
            if (typeof update.authorization_threshold === "number") {
              approver.authorization_threshold = update.authorization_threshold;
            }
          } else {
            const hash = (intent.body.params as { hash: string }).hash;
            intent.signatureHex = `0x${await state.signWith.signHex(hash.slice(2))}`;
          }
        }
        return json(200, intentView(intent));
      }
    }
    return json(404, { error: "Not found" });
  };

  return {
    fetch,
    requests,
    wallets,
    quorums,
    policies,
    intents,
    users,
    state,
    calls: (method: string, pattern: RegExp) =>
      requests.filter(
        (request) => request.method === method && pattern.test(request.path),
      ),
    /** A Privy user with a signing key, whose `jwt` the authenticate route accepts. */
    addUser: async (name: string): Promise<FakeUser> => {
      const pair = await generateP256KeyPair();
      const user: FakeUser = {
        userId: `did:privy:${name}`,
        jwt: `eyJ${name}.payload-${name}-0123456789.signature-${name}`,
        publicKey: pair.publicKey,
        privateKey: pair.privateKey,
      };
      users.set(user.userId, user);
      return user;
    },
  };
}

interface FakeUser {
  readonly userId: string;
  readonly jwt: string;
  readonly publicKey: string;
  readonly privateKey: string;
}

interface FakeIntent {
  readonly id: string;
  /** A raw sign (the default) or a key-quorum update. */
  readonly kind?: "RAW_SIGN" | "KEY_QUORUM";
  /** The resource: the wallet for a raw sign, the key quorum for an update. */
  readonly walletId: string;
  readonly url: string;
  readonly body: Record<string, unknown>;
  status: string;
  readonly customExpiry: boolean;
  readonly expiresAt: number;
  readonly signers: Set<string>;
  signatureHex?: string;
  /** The action's HTTP status of a failed intent (400: Privy's policy refused the signature). */
  failedStatusCode?: number;
}

function verifies(
  publicKeyDer: string,
  payload: Uint8Array,
  signature: string,
): boolean {
  try {
    return verify(
      "sha256",
      payload,
      createPublicKey({
        key: Buffer.from(publicKeyDer, "base64"),
        format: "der",
        type: "spki",
      }),
      Buffer.from(signature, "base64"),
    );
  } catch {
    return false;
  }
}

/** Privy's encryption of a user's signing key to the client's HPKE recipient key (P-256, HKDF-SHA256, ChaCha20). */
async function hpkeSeal(recipientSpkiBase64: string, plaintext: string) {
  const suite = new CipherSuite({
    kem: new DhkemP256HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: new Chacha20Poly1305(),
  });
  const spki = await crypto.subtle.importKey(
    "spki",
    Uint8Array.from(Buffer.from(recipientSpkiBase64, "base64")),
    { name: "ECDH", namedCurve: "P-256" },
    true,
    [],
  );
  const recipientPublicKey = await suite.kem.deserializePublicKey(
    await crypto.subtle.exportKey("raw", spki),
  );
  const sender = await suite.createSenderContext({ recipientPublicKey });
  const ciphertext = await sender.seal(
    Uint8Array.from(new TextEncoder().encode(plaintext)).buffer,
  );
  return {
    encapsulatedKey: Buffer.from(sender.enc).toString("base64"),
    ciphertext: Buffer.from(ciphertext).toString("base64"),
  };
}

type FakePrivyApi = ReturnType<typeof createFakePrivyApi>;

/**
 * For each signature in a raw-sign request's `privy-authorization-signature`, the names of the `candidates` keys (base64
 * DER SPKI) it verifies against, over the request as the fake verifies it. Independent of @privy-io/node's caches.
 */
function rawSignSigners(
  request: RecordedRequest | undefined,
  candidates: Readonly<Record<string, string>>,
): string[][] {
  if (!request) throw new Error("no request");
  const idempotencyKey = request.headers.get("privy-idempotency-key");
  const expiry = request.headers.get("privy-request-expiry");
  const payload = formatRequestForAuthorizationSignature({
    version: 1,
    method: "POST",
    url: request.url,
    body: request.body,
    headers: {
      "privy-app-id": APP_ID,
      ...(idempotencyKey ? { "privy-idempotency-key": idempotencyKey } : {}),
      ...(expiry ? { "privy-request-expiry": expiry } : {}),
    },
  });
  return (request.headers.get("privy-authorization-signature") ?? "")
    .split(",")
    .filter(Boolean)
    .map((signature) =>
      Object.entries(candidates)
        .filter(([, publicKey]) => verifies(publicKey, payload, signature))
        .map(([name]) => name),
    );
}

const managedAuth = (account: Cip103Account): TestAuth => ({
  type: "managed",
  publicKeyDer: account.publicKeyDer,
});

async function setup(
  options: {
    readonly onError?: (event: CantonPrivyServerErrorEvent) => void;
    readonly wallet?: Partial<ServerWalletConfig>;
    readonly authorizationContext?: Parameters<
      typeof createPrivyNodeServerWalletAdapter
    >[0]["authorizationContext"];
  } = {},
) {
  const key = await createEd25519Key("treasury");
  const authorization = await generateP256KeyPair();
  const api = createFakePrivyApi(key);
  const client = new PrivyClient({
    appId: APP_ID,
    appSecret: APP_SECRET,
    apiUrl: API_URL,
    fetch: api.fetch,
    maxRetries: 0,
    logLevel: "off",
  });
  const authorizationKey = await privyNodeAuthorizationKey({
    keyRef: "stage",
    privateKey: authorization.privateKey,
  });
  const privy = createPrivyNodeServerWalletAdapter({
    client,
    authorizationContext:
      options.authorizationContext ??
      ((keyRef) =>
        keyRef === "stage"
          ? { authorization_private_keys: [authorization.privateKey] }
          : undefined),
  });
  const { backend, ledger, partyLedger } = await createTestBackend(
    options.onError ? { onError: options.onError } : {},
  );
  const wallet = managedWallet(authorizationKey, privy, {
    resourceKey: "devnet/treasury",
    displayName: "Treasury",
    policy: allowAllPolicy(),
    ...options.wallet,
  });
  const onboard = (allowCreate = true) =>
    onboardCantonPrivyParty({
      wallet,
      allowCreate,
      audience: AUDIENCE,
      backend,
      auth: managedAuth,
      partyHint: "treasury",
    });
  const provider = () =>
    createCantonPrivyProvider({
      wallet,
      audience: AUDIENCE,
      partyId: key.partyId,
      networkId: "canton:devnet",
      backend,
      auth: managedAuth,
    });
  const externalId = deriveCantonPrivyStableId("canton_privy", [
    "devnet/treasury",
  ]);
  return {
    key,
    authorization,
    authorizationKey,
    api,
    client,
    privy,
    backend,
    ledger,
    partyLedger,
    wallet,
    onboard,
    provider,
    externalId,
  };
}

/** Seeds a wallet in the fake API as Privy would hold it (owned by a fresh one-key quorum unless changed). */
function seedWallet(
  api: FakePrivyApi,
  key: TestKey,
  ownerPublicKey: string,
  overrides: Partial<Wallet> & { readonly external_id: string },
  quorum: Partial<KeyQuorum> = {},
): Wallet {
  const id = `seeded-${api.wallets.length + 1}`;
  api.quorums.set(`quorum-${id}`, {
    id: `quorum-${id}`,
    authorization_keys: [{ public_key: ownerPublicKey, display_name: null }],
    authorization_threshold: 1,
    display_name: null,
    user_ids: null,
    ...quorum,
  });
  const wallet: Wallet = {
    id,
    address: key.address,
    chain_type: "canton",
    created_at: 1_700_000_000_000,
    exported_at: null,
    imported_at: null,
    owner_id: `quorum-${id}`,
    policy_ids: ["policy-1"],
    additional_signers: [],
    public_key: key.privyPublicKey,
    ...overrides,
  };
  api.wallets.push(wallet);
  return wallet;
}

/** Every string reachable from `value` (own properties, enumerable or not, and the cause chain). */
function strings(value: unknown, seen = new Set<unknown>()): string[] {
  if (typeof value === "string") return [value];
  if (typeof value !== "object" || value === null || seen.has(value)) {
    return typeof value === "function" ? [] : [String(value)];
  }
  seen.add(value);
  const out: string[] = [];
  if (value instanceof Error) {
    out.push(String(value), value.stack ?? "");
  }
  for (const name of Object.getOwnPropertyNames(value)) {
    out.push(name, ...strings((value as Record<string, unknown>)[name], seen));
  }
  try {
    out.push(JSON.stringify(value, Object.getOwnPropertyNames(value)) ?? "");
  } catch {
    // circular: covered by the walk
  }
  return out;
}

function expectNoSecrets(error: unknown, secrets: readonly string[]) {
  const text = strings(error).join("\n");
  for (const secret of secrets) {
    expect(secret.length).toBeGreaterThan(8);
    expect(text).not.toContain(secret);
  }
}

describe("createPrivyNodeServerWalletAdapter over a fake Privy API", () => {
  it("runs the README managed quick start: creates the wallet, onboards the party and executes", async () => {
    const s = await setup();
    const onboarded = await s.onboard();
    expect(onboarded).toMatchObject({
      partyId: s.key.partyId,
      outcome: "created",
    });

    const created = s.api.calls("POST", /^\/v1\/wallets$/u);
    expect(created).toHaveLength(1);
    expect(created[0]?.body).toEqual({
      chain_type: "canton",
      external_id: s.externalId,
      display_name: "Treasury",
      owner: { public_key: s.authorizationKey.publicKeyDer },
      policy_ids: ["policy-1"],
    });
    expect(created[0]?.headers.get("privy-idempotency-key")).toMatch(
      /^privy_wallet_/u,
    );
    expect(s.authorizationKey.publicKeyDer).toBe(s.authorization.publicKey);

    const signs = s.api.calls("POST", /\/raw_sign$/u);
    expect(signs).toHaveLength(1);
    const sign = signs[0]!;
    expect(sign.path).toBe("/v1/wallets/wallet-1/raw_sign");
    expect(sign.headers.get("privy-authorization-signature")).toBeTruthy();
    expect(sign.headers.get("privy-idempotency-key")).toMatch(
      /^privy_raw_sign_/u,
    );
    const hash = (sign.body?.params as { hash: string }).hash;
    expect(hash).toMatch(/^0x[0-9a-f]{68}$/u);
    expect(s.partyLedger.allocate).toHaveBeenCalledTimes(1);
    const expiry = Number(sign.headers.get("privy-request-expiry"));
    expect(Number.isSafeInteger(expiry)).toBe(true);
    expect(expiry).toBeGreaterThan(Date.now());

    const provider = await s.provider();
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferCommand()], commandId: "cmd-1" },
      }),
    ).resolves.toEqual({
      tx: {
        status: "executed",
        commandId: "cmd-1",
        payload: { updateId: "update-1", completionOffset: 42 },
      },
    });
    expect(s.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    const txSign = s.api.calls("POST", /\/raw_sign$/u)[1]!;
    const prepared = await s.ledger.prepareSubmission.mock.results[0]!.value;
    expect((txSign.body?.params as { hash: string }).hash).toBe(
      `0x${(prepared as { preparedTransactionHashHex: string }).preparedTransactionHashHex}`,
    );
    // Only one wallet was ever created; the provider recovered it by external ID.
    expect(s.api.calls("POST", /^\/v1\/wallets$/u)).toHaveLength(1);
  });

  it("recovers the wallet by external ID on a second onboarding, without creating one", async () => {
    const s = await setup();
    await s.onboard();
    const before = s.api.requests.length;
    await expect(s.onboard(false)).resolves.toMatchObject({
      partyId: s.key.partyId,
    });
    const later = s.api.requests.slice(before);
    expect(
      later.filter((r) => r.method === "POST" && r.path === "/v1/wallets"),
    ).toHaveLength(0);
    expect(later[0]?.path).toBe("/v1/wallets");
    expect(later[0]?.search.get("external_id")).toBe(s.externalId);
    expect(later[1]?.path).toBe("/v1/key_quorums/quorum-1");
  });

  it("finds an archived wallet and refuses it, never creating a replacement", async () => {
    const s = await setup();
    seedWallet(s.api, s.key, s.authorizationKey.publicKeyDer, {
      external_id: s.externalId,
      archived_at: 1_700_000_000_002,
    });
    for (const allowCreate of [true, false]) {
      const error = await s
        .onboard(allowCreate)
        .catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect(error).toMatchObject({
        code: "WALLET_OWNERSHIP_MISMATCH",
        phase: "wallet",
      });
    }
    await expect(s.provider()).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
    });
    // Every lookup asked for the one derived external ID, archived wallets too; nothing was created or signed.
    const lookups = s.api.calls("GET", /^\/v1\/wallets$/u);
    expect(lookups.length).toBeGreaterThan(0);
    for (const lookup of lookups) {
      expect(lookup.search.get("external_id")).toBe(s.externalId);
      expect(lookup.search.get("include_archived")).toBe("true");
    }
    expect(s.api.calls("POST", /.*/u)).toHaveLength(0);
  });

  it("refuses a missing wallet without allowCreate (no create request)", async () => {
    const s = await setup();
    await expect(s.onboard(false)).rejects.toMatchObject({
      code: "MANAGED_WALLET_REQUIRES_RECOVERY",
    });
    expect(s.api.calls("POST", /.*/u)).toHaveLength(0);
  });

  for (const [name, wallet, quorum] of [
    ["a two-key owner quorum", {}, { twoKeys: true }],
    ["a 2-of-n threshold", {}, { authorization_threshold: 2 }],
    ["an owner quorum with users", {}, { user_ids: ["did:privy:user"] }],
    ["a nested owner quorum", {}, { key_quorum_ids: ["quorum-x"] }],
    ["no owner", { owner_id: null }, {}],
    [
      "an additional signer",
      { additional_signers: [{ signer_id: "quorum-y" }] },
      {},
    ],
    ["an exported key", { exported_at: 1_700_000_000_001 }, {}],
    ["an imported key", { imported_at: 1_700_000_000_001 }, {}],
  ] as const) {
    it(`refuses ${name} as WALLET_OWNERSHIP_MISMATCH before any signing`, async () => {
      const s = await setup();
      const { twoKeys, ...quorumOverrides } = {
        twoKeys: false,
        ...quorum,
      } as { twoKeys: boolean } & Partial<KeyQuorum>;
      const extra = await generateP256KeyPair();
      seedWallet(
        s.api,
        s.key,
        s.authorizationKey.publicKeyDer,
        { external_id: s.externalId, ...wallet } as Partial<Wallet> & {
          external_id: string;
        },
        {
          ...quorumOverrides,
          ...(twoKeys
            ? {
                authorization_keys: [
                  {
                    public_key: s.authorizationKey.publicKeyDer,
                    display_name: null,
                  },
                  { public_key: extra.publicKey, display_name: null },
                ],
              }
            : {}),
        },
      );
      await expect(s.onboard()).rejects.toMatchObject({
        code: "WALLET_OWNERSHIP_MISMATCH",
      });
      await expect(s.provider()).rejects.toMatchObject({
        code: "WALLET_OWNERSHIP_MISMATCH",
      });
      expect(s.api.calls("POST", /.*/u)).toHaveLength(0);
    });
  }

  for (const [name, additionalSigners] of [
    ["without additional_signers", undefined],
    ["whose additional_signers is not an array", {}],
  ] as const) {
    it(`refuses a wallet ${name} as PRIVY_INVALID_RESPONSE before any signing`, async () => {
      const s = await setup();
      seedWallet(s.api, s.key, s.authorizationKey.publicKeyDer, {
        external_id: s.externalId,
        additional_signers: additionalSigners,
      } as unknown as Partial<Wallet> & { external_id: string });
      await expect(s.onboard()).rejects.toMatchObject({
        code: "PRIVY_INVALID_RESPONSE",
        message: "Privy returned invalid managed-wallet metadata.",
      });
      await expect(s.provider()).rejects.toMatchObject({
        code: "PRIVY_INVALID_RESPONSE",
      });
      expect(s.api.calls("POST", /.*/u)).toHaveLength(0);
    });
  }

  it("leaves the owner key, policy set and address to the core's exact checks", async () => {
    const other = await generateP256KeyPair();
    const otherKey = await createEd25519Key("other");
    for (const [overrides, owner, code] of [
      [{}, other.publicKey, "WALLET_OWNERSHIP_MISMATCH"],
      [{ policy_ids: ["policy-2"] }, undefined, "WALLET_POLICY_MISMATCH"],
      [{ address: otherKey.address }, undefined, "WALLET_PUBLIC_KEY_MISMATCH"],
    ] as const) {
      const s = await setup();
      seedWallet(s.api, s.key, owner ?? s.authorizationKey.publicKeyDer, {
        external_id: s.externalId,
        ...(overrides as Partial<Wallet>),
      });
      await expect(s.onboard()).rejects.toMatchObject({ code });
      expect(s.api.calls("POST", /.*/u)).toHaveLength(0);
    }
  });

  it("refuses a Solana or Stellar wallet from Privy before any signing", async () => {
    for (const chain_type of ["solana", "stellar"] as const) {
      const s = await setup();
      seedWallet(s.api, s.key, s.authorizationKey.publicKeyDer, {
        external_id: s.externalId,
        chain_type,
      } as Partial<Wallet> & { external_id: string });
      for (const attempt of [() => s.onboard(), () => s.provider()]) {
        await expect(attempt(), chain_type).rejects.toMatchObject({
          code: "PRIVY_INVALID_RESPONSE",
          phase: "wallet",
          message: "The managed Privy wallet is not a canton wallet.",
        });
      }
      // No wallet creation and no raw signing.
      expect(s.api.calls("POST", /.*/u), chain_type).toHaveLength(0);
    }
  });

  it("reports a quorum-owned wallet as its owner quorum, which the core refuses for a single-key wallet before any signing", async () => {
    const s = await setup();
    // A 2-of-2 quorum of the app's key and a user: an organization wallet, not the single-key wallet configured.
    seedWallet(
      s.api,
      s.key,
      s.authorizationKey.publicKeyDer,
      {
        external_id: s.externalId,
        additional_signers: [{ signer_id: "kq-y" }],
      },
      { authorization_threshold: 2, user_ids: ["did:privy:alice"] },
    );
    const found = await s.privy.findWalletByExternalId({
      externalId: s.externalId,
    });
    expect(found).toEqual({
      walletId: "seeded-1",
      externalId: s.externalId,
      address: s.key.address,
      publicKeyDer: privyCantonPublicKeyToDer(s.key.privyPublicKey),
      ownerKeyQuorum: {
        keyQuorumId: "quorum-seeded-1",
        threshold: 2,
        userIds: ["did:privy:alice"],
        authorizationPublicKeysDer: [s.authorizationKey.publicKeyDer],
        nestedKeyQuorumIds: [],
      },
      additionalSignerIds: ["kq-y"],
      policyIds: ["policy-1"],
    });
    for (const attempt of [() => s.onboard(), () => s.provider()]) {
      await expect(attempt()).rejects.toMatchObject({
        code: "WALLET_OWNERSHIP_MISMATCH",
        message: "The managed Privy wallet has an unexpected owner.",
      });
    }
    expect(s.api.calls("POST", /.*/u)).toHaveLength(0);
  });

  it("refuses a wallet derived from another wallet (parent_wallet_id) before any signing", async () => {
    const s = await setup();
    seedWallet(s.api, s.key, s.authorizationKey.publicKeyDer, {
      external_id: s.externalId,
      parent_wallet_id: "wallet-hd-root",
    });
    for (const attempt of [() => s.onboard(), () => s.provider()]) {
      await expect(attempt()).rejects.toMatchObject({
        code: "WALLET_OWNERSHIP_MISMATCH",
        phase: "wallet",
        message:
          "The managed Privy wallet has no owner quorum, or its key was exported, imported or derived from another wallet.",
      });
    }
    expect(s.api.calls("POST", /.*/u)).toHaveLength(0);
    // Not derived (null) is the ordinary wallet.
    s.api.wallets[0]!.parent_wallet_id = null;
    await expect(s.onboard()).resolves.toMatchObject({
      partyId: s.key.partyId,
    });
  });

  it("refuses a wallet without a canton public key as PRIVY_INVALID_RESPONSE", async () => {
    const s = await setup();
    const wallet = seedWallet(s.api, s.key, s.authorizationKey.publicKeyDer, {
      external_id: s.externalId,
    });
    delete wallet.public_key;
    await expect(s.onboard()).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
    });
  });

  it("refuses two wallets for one external ID", async () => {
    const s = await setup();
    for (let i = 0; i < 2; i += 1) {
      seedWallet(s.api, s.key, s.authorizationKey.publicKeyDer, {
        external_id: s.externalId,
      });
    }
    await expect(s.onboard()).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
    });
    expect(s.api.calls("POST", /.*/u)).toHaveLength(0);
  });

  it("refuses an unknown authorization key reference with no raw-sign request", async () => {
    for (const authorizationContext of [
      () => undefined,
      () => ({}),
      () => ({ authorization_private_keys: [] }),
      () => {
        throw new Error("kms down: secret-handle-0123456789");
      },
      async () =>
        Promise.reject(new Error("kms down: secret-handle-0123456789")),
    ]) {
      const s = await setup({ authorizationContext });
      const error = await s.onboard().catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect(error).toMatchObject({
        code: "AUTHORIZATION_KEY_UNAVAILABLE",
        phase: "authorization-key",
      });
      expect((error as CantonPrivyError).message).not.toContain("stage");
      expectNoSecrets(error, ["secret-handle-0123456789"]);
      expect(s.api.calls("POST", /\/raw_sign$/u)).toHaveLength(0);
    }
  });

  it("reports a failing sign_fns (KMS) signer as AUTHORIZATION_KEY_UNAVAILABLE, retryable, before any raw-sign request", async () => {
    for (const fail of [
      async () => {
        throw new Error("kms throttled: secret-handle-0123456789");
      },
      () => {
        throw new Error("kms down: secret-handle-0123456789");
      },
    ]) {
      const s = await setup({
        authorizationContext: () => ({ sign_fns: [fail as never] }),
      });
      const error = await s.onboard().catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect(error).toMatchObject({
        code: "AUTHORIZATION_KEY_UNAVAILABLE",
        phase: "authorization-key",
        retryable: true,
      });
      expect((error as CantonPrivyError).cause).toBeUndefined();
      expectNoSecrets(error, ["secret-handle-0123456789", APP_SECRET]);
      expect(s.api.calls("POST", /\/raw_sign$/u)).toHaveLength(0);
    }
  });

  it("raw-signs under the key reference it validated, even if the app's config object changes afterwards", async () => {
    for (const changed of [undefined, "other-key\nref"]) {
      const s = await setup();
      const seen: string[] = [];
      const config = { ...s.authorizationKey } as { keyRef: unknown };
      const privy: CantonPrivyServerWalletAdapter = {
        ...s.privy,
        async findWalletByExternalId(input) {
          const found = await s.privy.findWalletByExternalId(input);
          config.keyRef = changed; // the app's object changes while the lookup is awaited
          return found;
        },
        async createWallet(input) {
          const created = await s.privy.createWallet(input);
          config.keyRef = changed;
          return created;
        },
        async rawSign(input) {
          seen.push(input.authorizationKeyRef);
          return s.privy.rawSign(input);
        },
      };
      config.keyRef = " stage ";
      await expect(
        onboardCantonPrivyParty({
          wallet: managedWallet(config as never, privy, {
            resourceKey: "devnet/treasury",
            displayName: "Treasury",
          }),
          allowCreate: true,
          audience: AUDIENCE,
          backend: s.backend,
          auth: managedAuth,
          partyHint: "treasury",
        }),
      ).resolves.toMatchObject({ partyId: s.key.partyId });
      expect(seen).toEqual(["stage"]);
    }
  });

  it("refuses a wallet with no authorization key before any Privy request", async () => {
    for (const authorizationKey of [
      undefined,
      { keyRef: "stage" },
      { keyRef: " ", publicKeyDer: "" },
    ]) {
      const s = await setup({
        wallet: { authorizationKey: authorizationKey as never },
      });
      for (const run of [() => s.onboard(), () => s.provider()]) {
        const error = await run().catch((caught: unknown) => caught);
        expect(error).toBeInstanceOf(CantonPrivyError);
        expect(error).toMatchObject({
          code: "AUTHORIZATION_KEY_UNAVAILABLE",
          phase: "authorization-key",
        });
        expectNoSecrets(error, [APP_SECRET, s.authorization.privateKey]);
      }
      expect(s.api.requests).toHaveLength(0);
    }
  });

  it("refuses a signature from another key before execute", async () => {
    const s = await setup();
    await s.onboard();
    s.api.state.signWith = await createEd25519Key("intruder");
    const provider = await s.provider();
    await expect(
      provider.request({
        method: "prepareExecuteAndWait",
        params: { commands: [mintOfferCommand()], commandId: "cmd-2" },
      }),
    ).rejects.toMatchObject({ code: -32000 });
    expect(s.api.calls("POST", /\/raw_sign$/u)).toHaveLength(2);
    expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("refuses a raw-sign response that is not hex", async () => {
    const s = await setup();
    s.api.state.override = (request) =>
      request.path.endsWith("/raw_sign")
        ? json(200, {
            method: "raw_sign",
            data: { encoding: "base64", signature: "AAAA" },
          })
        : undefined;
    await expect(s.onboard()).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
      phase: "raw-sign",
    });
  });

  describe("never surfaces secrets from a Privy failure", () => {
    for (const [status, retryable] of [
      [400, false],
      [401, false],
      [404, false],
      [429, true],
      [500, true],
      [503, true],
    ] as const) {
      for (const route of ["list", "create", "quorum", "raw_sign"] as const) {
        it(`${status} on ${route}`, async () => {
          const s = await setup();
          if (route === "quorum" || route === "raw_sign") await s.onboard();
          const matches = (request: RecordedRequest) =>
            route === "list"
              ? request.method === "GET" && request.path === "/v1/wallets"
              : route === "create"
                ? request.method === "POST" && request.path === "/v1/wallets"
                : route === "quorum"
                  ? request.path.startsWith("/v1/key_quorums/")
                  : request.path.endsWith("/raw_sign");
          const echoed: string[] = [];
          s.api.state.override = (request) => {
            if (!matches(request)) return undefined;
            // A hostile body: everything the request carried, echoed back.
            const echo = [
              APP_SECRET,
              BASIC,
              s.authorization.privateKey,
              request.headers.get("authorization") ?? "",
              request.headers.get("privy-authorization-signature") ?? "",
            ];
            echoed.push(...echo.filter(Boolean));
            return json(status, { error: echo.join(" "), message: echo });
          };
          const run = () =>
            route === "create" || route === "list"
              ? s.onboard()
              : route === "quorum"
                ? s.onboard(false)
                : s.provider().then((provider) =>
                    provider.request({
                      method: "prepareExecuteAndWait",
                      params: {
                        commands: [mintOfferCommand()],
                        commandId: "cmd-3",
                      },
                    }),
                  );
          const error = await run().catch((caught: unknown) => caught);
          expect(error).toBeInstanceOf(Error);
          if (route !== "raw_sign") {
            expect(error).toBeInstanceOf(CantonPrivyError);
            expect(error).toMatchObject({
              code: "PRIVY_UNAVAILABLE",
              phase: "wallet",
              retryable,
              safeContext: { privyStatus: status },
            });
            expect((error as CantonPrivyError).cause).toBeUndefined();
          } else {
            expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
          }
          expect(echoed.length).toBeGreaterThan(0);
          expectNoSecrets(error, [
            APP_SECRET,
            btoa(`${APP_ID}:${APP_SECRET}`),
            s.authorization.privateKey,
            ...echoed.filter((value) => value.length > 8),
          ]);
        });
      }
    }

    it("raw signing failure: PRIVY_UNAVAILABLE with only the status, through onboarding", async () => {
      const s = await setup();
      s.api.state.override = (request) =>
        request.path.endsWith("/raw_sign")
          ? json(500, { error: `${APP_SECRET} ${s.authorization.privateKey}` })
          : undefined;
      const error = await s.onboard().catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect(error).toMatchObject({
        code: "PRIVY_UNAVAILABLE",
        phase: "raw-sign",
        retryable: true,
        safeContext: { privyStatus: 500 },
        message: "Privy raw signing failed.",
      });
      expect((error as CantonPrivyError).cause).toBeUndefined();
      expectNoSecrets(error, [APP_SECRET, s.authorization.privateKey]);
    });

    it("a network failure is retryable and carries no secret", async () => {
      const s = await setup();
      const fetchFailure = new TypeError(`fetch failed: ${APP_SECRET}`);
      const client = new PrivyClient({
        appId: APP_ID,
        appSecret: APP_SECRET,
        apiUrl: API_URL,
        fetch: async () => {
          throw fetchFailure;
        },
        maxRetries: 0,
        logLevel: "off",
      });
      const privy = createPrivyNodeServerWalletAdapter({
        client,
        authorizationContext: () => ({
          authorization_private_keys: [s.authorization.privateKey],
        }),
      });
      const error = await onboardCantonPrivyParty({
        wallet: managedWallet(s.authorizationKey, privy),
        allowCreate: true,
        audience: AUDIENCE,
        backend: s.backend,
        auth: managedAuth,
        partyHint: "treasury",
      }).catch((caught: unknown) => caught);
      expect(error).toMatchObject({
        code: "PRIVY_UNAVAILABLE",
        retryable: true,
        safeContext: {},
      });
      expectNoSecrets(error, [APP_SECRET]);
    });

    it("a local error from Privy's client (a malformed private key) is not retryable and not echoed", async () => {
      const s = await setup({
        authorizationContext: () => ({
          authorization_private_keys: ["not-a-key-but-secret-0123456789"],
        }),
      });
      const error = await s.onboard().catch((caught: unknown) => caught);
      expect(error).toMatchObject({
        code: "PRIVY_UNAVAILABLE",
        phase: "raw-sign",
        retryable: false,
      });
      expectNoSecrets(error, ["not-a-key-but-secret-0123456789"]);
      expect(s.api.calls("POST", /\/raw_sign$/u)).toHaveLength(0);
    });

    it("the backend's onError and the provider's error data carry no secret", async () => {
      const events: CantonPrivyServerErrorEvent[] = [];
      const s = await setup({ onError: (event) => events.push(event) });
      await s.onboard();
      s.api.state.override = (request) =>
        request.path.endsWith("/raw_sign")
          ? json(401, {
              error: `${APP_SECRET} ${BASIC} ${s.authorization.privateKey}`,
            })
          : undefined;
      const provider = await s.provider();
      const error = await provider
        .request({
          method: "prepareExecuteAndWait",
          params: { commands: [mintOfferCommand()], commandId: "cmd-4" },
        })
        .catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(Error);
      for (const value of [error, events]) {
        expectNoSecrets(value, [
          APP_SECRET,
          btoa(`${APP_ID}:${APP_SECRET}`),
          s.authorization.privateKey,
        ]);
      }
      expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    });
  });
});

type OrgAuth = { readonly userId: string };

const HOUR = 60 * 60_000;

/** The JWTs the client exchanged for their users' signing keys. */
function authenticatedJwts(api: FakePrivyApi): Set<unknown> {
  return new Set(
    api
      .calls("POST", /^\/v1\/wallets\/authenticate$/u)
      .map((request) => request.body?.user_jwt),
  );
}

const ORGANIZATION_ID = "0b6f2c1e-acme-4c1d-9f00-000000000001";

/**
 * An organization over the fake Privy API: `users` Privy users, a key quorum of them and its policy (created by
 * `createPrivyNodeOrganizationQuorum`), the adapter over a real `PrivyClient`, and a backend with `organization`. The
 * app's own authorization key is a member only with `appKeyMember` (added to the quorum at Privy, with a threshold of
 * every member, and declared on the wallet's `keyQuorum`).
 */
async function orgSetup(
  options: {
    readonly users?: 1 | 2 | 3;
    readonly appKeyMember?: boolean;
    /** The quorum's threshold; every member by default. */
    readonly threshold?: number;
    /** How far the backend's clock runs ahead of the app server's; none by default. */
    readonly backendClockAheadMs?: number;
  } = {},
) {
  const key = await createEd25519Key("acme");
  const api = createFakePrivyApi(key);
  const members: FakeUser[] = [];
  for (const name of ["alice", "bob", "carol"].slice(0, options.users ?? 2)) {
    members.push(await api.addUser(name));
  }
  const client = new PrivyClient({
    appId: APP_ID,
    appSecret: APP_SECRET,
    apiUrl: API_URL,
    fetch: api.fetch,
    maxRetries: 0,
    logLevel: "off",
  });
  const app = await generateP256KeyPair();
  const authorizationKey = await privyNodeAuthorizationKey({
    keyRef: "stage",
    privateKey: app.privateKey,
  });
  const authorizationContext = vi.fn((keyRef: string) =>
    keyRef === "stage"
      ? { authorization_private_keys: [app.privateKey] }
      : undefined,
  );
  const privy = createPrivyNodeServerWalletAdapter({
    client,
    authorizationContext,
  });
  const organization = await createPrivyNodeOrganizationQuorum({
    client,
    userIds: members.map((member) => member.userId),
    threshold: options.threshold ?? members.length,
    organizationId: ORGANIZATION_ID,
    displayName: "Acme",
    policyName: "Acme canton signatures",
  });
  let keyQuorum = organization.keyQuorum;
  if (options.appKeyMember) {
    const quorum = api.quorums.get(keyQuorum.keyQuorumId)!;
    quorum.authorization_keys = [
      { public_key: authorizationKey.publicKeyDer, display_name: null },
    ];
    quorum.authorization_threshold = members.length + 1;
    keyQuorum = {
      ...keyQuorum,
      threshold: members.length + 1,
      authorizationPublicKeysDer: [authorizationKey.publicKeyDer],
    };
  }
  const ledger = createTestLedger();
  const partyLedger = createTestPartyLedger();
  const backend = await backendFor<OrgAuth>({
    networkId: NETWORK_ID,
    audience: AUDIENCE,
    secret: SECRET,
    replayStore: createInMemoryCantonPrivyReplayStore(),
    ledger,
    synchronizerId: SYNCHRONIZER,
    parties: partyLedger,
    organization: {
      keyQuorum: () => keyQuorum,
    },
    ...(options.backendClockAheadMs !== undefined
      ? { now: () => Date.now() + options.backendClockAheadMs! }
      : {}),
    policy: {
      writes: () => true,
      account: async (_auth, claimed) => claimed,
      commands: allowChoices(Object.values(TOKEN_WALLET_ACTIONS)),
      party: {
        allow: () => true,
      },
      organization: {
        actor: () => true,
      },
    },
  });
  const wallet: ServerWalletConfig = {
    kind: "server",
    resourceKey: "devnet/org/acme",
    displayName: "Acme treasury",
    authorizationKey,
    privy,
    policy: allowAllPolicy({ privyPolicyIds: [organization.policyId] }),
    keyQuorum,
  };
  const base = (userId: string, walletOverride = wallet) => ({
    wallet: walletOverride,
    audience: AUDIENCE,
    partyId: key.partyId,
    backend,
    auth: { userId },
  });
  const approvalOf = (member: FakeUser) => ({
    userId: member.userId,
    jwt: member.jwt,
  });
  /** Creates the wallet and allocates its party with every member's approval, synchronously. */
  const onboard = async () => {
    await createCantonPrivyOrganizationWallet({ wallet });
    return onboardCantonPrivyParty({
      wallet,
      allowCreate: false,
      audience: AUDIENCE,
      backend,
      auth: { userId: members[0]!.userId },
      partyHint: "acme",
      approvals: { users: members.map(approvalOf) },
    });
  };
  const propose = (commandId: string, walletOverride = wallet) =>
    proposeCantonPrivyOrganizationTransaction({
      ...base(members[0]!.userId, walletOverride),
      ttlMs: HOUR,
      command: mintOfferCommand(),
      commandId,
    });
  const externalId = deriveCantonPrivyStableId("canton_privy", [
    "devnet/org/acme",
  ]);
  return {
    key,
    api,
    members,
    client,
    app,
    authorizationKey,
    authorizationContext,
    privy,
    organization,
    ledger,
    partyLedger,
    backend,
    wallet,
    base,
    approvalOf,
    onboard,
    propose,
    externalId,
  };
}

type OrgEnv = Awaited<ReturnType<typeof orgSetup>>;

/** A proposal's ticket, once it is pending. */
async function pendingTicket(
  pending: Promise<CantonPrivyOrganizationStatus>,
): Promise<CantonPrivyOrganizationTicket> {
  const status = await pending;
  if (status.status !== "pending") throw new Error("not pending");
  return status.ticket;
}

function approve(
  s: OrgEnv,
  ticket: CantonPrivyOrganizationTicket,
  member: FakeUser,
) {
  return approveCantonPrivyOrganizationTransaction({
    ...s.base(member.userId),
    ticket,
    approval: s.approvalOf(member),
  });
}

describe("organization (key-quorum) wallets over a fake Privy API", () => {
  it("2-of-2 user quorum: creates the quorum, its policy and the wallet, onboards with both members, and executes a proposal both approve", async () => {
    const s = await orgSetup({ users: 2 });
    const [alice, bob] = s.members as [FakeUser, FakeUser];
    expect(s.api.calls("POST", /^\/v1\/key_quorums$/u)).toHaveLength(1);
    expect(s.api.calls("POST", /^\/v1\/key_quorums$/u)[0]?.body).toEqual({
      user_ids: [alice.userId, bob.userId],
      authorization_threshold: 2,
      display_name: s.organization.displayName,
    });
    // The name, then a short hash of the organization's own ID, so Privy never answers another organization's quorum.
    expect(s.organization.displayName).toMatch(/^Acme · [A-Za-z0-9_-]{10}$/u);
    expect(s.organization.displayName).not.toContain(ORGANIZATION_ID);
    const policy = s.api.calls("POST", /^\/v1\/policies$/u);
    expect(policy).toHaveLength(1);
    expect(policy[0]?.body).toEqual({
      version: "1.0",
      name: "Acme canton signatures",
      chain_type: "canton",
      owner_id: "kq-1",
      rules: [
        {
          name: "Acme canton signatures",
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
    expect(policy[0]?.headers.get("privy-idempotency-key")).toBe(
      deriveCantonPrivyStableId("privy_org_policy", [
        "kq-1",
        ORGANIZATION_ID,
        "Acme canton signatures",
      ]),
    );
    expect(s.organization).toEqual({
      keyQuorum: {
        keyQuorumId: "kq-1",
        threshold: 2,
        userIds: [alice.userId, bob.userId],
        authorizationPublicKeysDer: [],
      },
      policyId: "policy-2",
      displayName: s.organization.displayName,
    });

    await expect(s.onboard()).resolves.toMatchObject({
      partyId: s.key.partyId,
      outcome: "created",
    });
    const created = s.api.calls("POST", /^\/v1\/wallets$/u);
    expect(created).toHaveLength(1);
    expect(created[0]?.body).toEqual({
      chain_type: "canton",
      external_id: s.externalId,
      display_name: "Acme treasury",
      owner_id: "kq-1",
      additional_signers: [],
      policy_ids: ["policy-2"],
    });
    expect(created[0]?.headers.get("privy-idempotency-key")).toMatch(
      /^privy_wallet_/u,
    );
    // The synchronous quorum signature: both members' keys (from their JWTs), never the app's key.
    const signs = s.api.calls("POST", /^\/v1\/wallets\/[^/]+\/raw_sign$/u);
    expect(signs).toHaveLength(1);
    expect(
      signs[0]?.headers.get("privy-authorization-signature")?.split(","),
    ).toHaveLength(2);
    expect(authenticatedJwts(s.api)).toEqual(new Set([alice.jwt, bob.jwt]));
    expect(s.authorizationContext).not.toHaveBeenCalled();
    expect(s.partyLedger.allocate).toHaveBeenCalledTimes(1);
    await expect(
      s.privy.findWalletByExternalId({ externalId: s.externalId }),
    ).resolves.toMatchObject({
      ownerKeyQuorum: { keyQuorumId: "kq-1", threshold: 2 },
      additionalSignerIds: [],
    });

    const proposed = await s.propose("org-cmd-1");
    expect(proposed).toMatchObject({
      status: "pending",
      intentStatus: "pending",
      approvals: [{ threshold: 2, approved: 0 }],
    });
    if (proposed.status !== "pending") throw new Error("not pending");
    const { ticket } = proposed;
    const intentCreate = s.api.calls("POST", /^\/v1\/intents\/wallets\//u);
    expect(intentCreate).toHaveLength(1);
    expect(intentCreate[0]?.path).toBe("/v1/intents/wallets/wallet-3/raw_sign");
    expect(intentCreate[0]?.body).toEqual({
      params: { hash: `0x${ticket.prepared.payloadHex}` },
    });
    // The prepared operation's expiry, in milliseconds; Privy offers no idempotency key for intents.
    expect(Number(intentCreate[0]?.headers.get("privy-request-expiry"))).toBe(
      Date.parse(ticket.prepared.expiresAt),
    );
    expect(intentCreate[0]?.headers.get("privy-idempotency-key")).toBeNull();
    expect(ticket.intentId).toBe("intent-4");

    await expect(approve(s, ticket, alice)).resolves.toMatchObject({
      status: "pending",
      approvals: [{ threshold: 2, approved: 1 }],
    });
    await expect(
      resumeCantonPrivyOrganizationTransaction({ ...s.base("job"), ticket }),
    ).resolves.toMatchObject({
      status: "pending",
      approvals: [{ threshold: 2, approved: 1 }],
    });
    expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    await expect(approve(s, ticket, bob)).resolves.toMatchObject({
      status: "executed",
      commandId: "org-cmd-1",
      updateId: "update-1",
    });
    expect(s.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    expect(
      s.api.calls("POST", /^\/v1\/intents\/[^/]+\/authorize$/u),
    ).toHaveLength(2);
    expect(s.authorizationContext).not.toHaveBeenCalled();
  });

  it("1-of-1 user quorum: proposes the party, allocates it on the member's approval, and executes a proposal the member approves", async () => {
    const s = await orgSetup({ users: 1 });
    const [alice] = s.members as [FakeUser];
    await createCantonPrivyOrganizationWallet({ wallet: s.wallet });
    const party = await proposeCantonPrivyOrganizationParty({
      wallet: s.wallet,
      audience: AUDIENCE,
      backend: s.backend,
      auth: { userId: alice.userId },
      ttlMs: HOUR,
      partyHint: "acme",
    });
    expect(party).toMatchObject({
      status: "pending",
      partyId: s.key.partyId,
      approvals: [{ threshold: 1, approved: 0 }],
    });
    if (party.status !== "pending") throw new Error("not pending");
    expect(s.api.calls("POST", /^\/v1\/wallets$/u)[0]?.body).toMatchObject({
      owner_id: "kq-1",
      policy_ids: ["policy-2"],
    });
    // A one-user quorum is an organization quorum, never a single-key owner.
    await expect(
      s.privy.findWalletByExternalId({ externalId: s.externalId }),
    ).resolves.toMatchObject({
      ownerKeyQuorum: {
        keyQuorumId: "kq-1",
        threshold: 1,
        userIds: [alice.userId],
        authorizationPublicKeysDer: [],
        nestedKeyQuorumIds: [],
      },
    });
    await expect(
      approveCantonPrivyOrganizationParty({
        wallet: s.wallet,
        audience: AUDIENCE,
        backend: s.backend,
        auth: { userId: alice.userId },
        ticket: party.ticket,
        approval: s.approvalOf(alice),
      }),
    ).resolves.toMatchObject({
      status: "allocated",
      partyId: s.key.partyId,
      outcome: "created",
    });
    expect(s.partyLedger.allocate).toHaveBeenCalledTimes(1);

    const ticket = await pendingTicket(s.propose("org-cmd-2"));
    await expect(approve(s, ticket, alice)).resolves.toMatchObject({
      status: "executed",
      commandId: "org-cmd-2",
    });
    expect(s.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    // Never a synchronous signature, and never the app's key.
    expect(
      s.api.calls("POST", /^\/v1\/wallets\/[^/]+\/raw_sign$/u),
    ).toHaveLength(0);
    expect(s.authorizationContext).not.toHaveBeenCalled();
  });

  it("rejects a proposal at Privy and closes it", async () => {
    const s = await orgSetup({ users: 2 });
    await s.onboard();
    const ticket = await pendingTicket(s.propose("org-cmd-3"));
    await expect(
      rejectCantonPrivyOrganizationTransaction({
        ...s.base(s.members[1]!.userId),
        ticket,
      }),
    ).resolves.toBeUndefined();
    const rejects = s.api.calls("POST", /^\/v1\/intents\/[^/]+\/reject$/u);
    expect(rejects.map((request) => request.path)).toEqual([
      `/v1/intents/${ticket.intentId}/reject`,
    ]);
    expect(s.api.intents.get(ticket.intentId)?.status).toBe("rejected");
    await expect(
      s.privy.getIntent!({ intentId: ticket.intentId }),
    ).resolves.toMatchObject({ status: "rejected", intentType: "RAW_SIGN" });
    // Approving it now cannot sign it.
    await expect(approve(s, ticket, s.members[0]!)).rejects.toBeInstanceOf(
      Error,
    );
    expect(s.api.calls("POST", /\/authorize$/u)).toHaveLength(0);
    expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  for (const [name, transform] of [
    [
      "an unknown status",
      (intent: Record<string, unknown>) => ({ ...intent, status: "approved" }),
    ],
    [
      "no status",
      ({ status: _status, ...intent }: Record<string, unknown>) => intent,
    ],
    [
      "an executed intent without action_result.response_body.data.signature",
      (intent: Record<string, unknown>) => ({
        ...intent,
        status: "executed",
        action_result: {
          status_code: 200,
          executed_at: 1,
          response_body: { signature: `0x${"ab".repeat(64)}` },
        },
      }),
    ],
    [
      "an executed intent without action_result",
      (intent: Record<string, unknown>) => ({ ...intent, status: "executed" }),
    ],
    [
      "an expiry that is not a number",
      (intent: Record<string, unknown>) => ({
        ...intent,
        expires_at: "1700000000",
      }),
    ],
    [
      "no created_at",
      ({ created_at: _created, ...intent }: Record<string, unknown>) => intent,
    ],
    [
      "no authorization_details (who approved)",
      ({
        authorization_details: _details,
        ...intent
      }: Record<string, unknown>) => intent,
    ],
    [
      "no hash",
      (intent: Record<string, unknown>) => ({
        ...intent,
        request_details: { method: "POST", url: "u", body: {} },
      }),
    ],
    [
      "a wrapped owner quorum whose members include a nested quorum",
      (intent: Record<string, unknown>) => ({
        ...intent,
        authorization_details: [
          {
            threshold: 1,
            members: [
              {
                type: "key_quorum",
                key_quorum_id: "kq-1",
                threshold: 1,
                threshold_met: true,
                members: [
                  {
                    type: "key_quorum",
                    key_quorum_id: "kq-nested",
                    threshold_met: true,
                  },
                ],
              },
            ],
          },
        ],
      }),
    ],
    [
      "an unknown approval member",
      (intent: Record<string, unknown>) => ({
        ...intent,
        authorization_details: [
          { threshold: 1, members: [{ type: "robot", signed_at: null }] },
        ],
      }),
    ],
  ] as const) {
    it(`refuses ${name} as PRIVY_INVALID_RESPONSE, before any approval is sent or anything executes`, async () => {
      const s = await orgSetup({ users: 1 });
      await s.onboard();
      const ticket = await pendingTicket(s.propose("org-cmd-4"));
      s.api.state.transformIntent = transform;
      await expect(
        s.privy.getIntent!({ intentId: ticket.intentId }),
      ).rejects.toMatchObject({
        code: "PRIVY_INVALID_RESPONSE",
        phase: "raw-sign",
      });
      for (const run of [
        () =>
          resumeCantonPrivyOrganizationTransaction({
            ...s.base("job"),
            ticket,
          }),
        () => approve(s, ticket, s.members[0]!),
        () =>
          rejectCantonPrivyOrganizationTransaction({
            ...s.base("job"),
            ticket,
          }),
      ]) {
        await expect(run()).rejects.toMatchObject({
          code: "PRIVY_INVALID_RESPONSE",
        });
      }
      expect(s.api.calls("POST", /\/(authorize|reject)$/u)).toHaveLength(0);
      expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
      expect(s.api.intents.get(ticket.intentId)?.status).toBe("pending");
    });
  }

  it("refuses a quorum whose members, threshold or ID differ from wallet.keyQuorum before any Privy write", async () => {
    const s = await orgSetup({ users: 2 });
    await s.onboard();
    const quorum = s.organization.keyQuorum;
    const [alice] = s.members as [FakeUser];
    for (const keyQuorum of [
      { ...quorum, userIds: [alice.userId, "did:privy:mallory"] },
      { ...quorum, userIds: [alice.userId], threshold: 1 },
      { ...quorum, threshold: 1 },
      { ...quorum, keyQuorumId: "kq-other" },
      {
        ...quorum,
        authorizationPublicKeysDer: [s.authorizationKey.publicKeyDer],
      },
    ]) {
      const before = s.api.requests.length;
      await expect(
        s.propose("org-cmd-5", { ...s.wallet, keyQuorum }),
      ).rejects.toMatchObject({ code: "WALLET_OWNERSHIP_MISMATCH" });
      expect(
        s.api.requests.slice(before).filter((r) => r.method === "POST"),
      ).toHaveLength(0);
    }
    expect(s.ledger.prepareSubmission).not.toHaveBeenCalled();
  });

  it("refuses nested quorums, unexpected additional signers and a malformed quorum before any Privy write", async () => {
    const s = await orgSetup({ users: 2 });
    await s.onboard();
    const wallet = s.api.wallets[0]!;
    const quorum = s.api.quorums.get("kq-1")!;
    const posts = () => s.api.calls("POST", /.*/u).length;
    const before = posts();

    quorum.key_quorum_ids = ["kq-x"];
    await expect(s.propose("org-cmd-6")).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
      message:
        "The organization wallet's key quorum nests other quorums, which are not supported.",
    });
    delete quorum.key_quorum_ids;

    wallet.additional_signers = [{ signer_id: "kq-y" }];
    await expect(s.propose("org-cmd-6")).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
      message: "The managed Privy wallet has unexpected additional signers.",
    });
    // Exactly the configured signers pass the core's check.
    await expect(
      s.propose("org-cmd-6b", { ...s.wallet, additionalSignerIds: ["kq-y"] }),
    ).resolves.toMatchObject({ status: "pending" });
    const afterProposal = posts();
    wallet.additional_signers = [{} as { signer_id: string }];
    await expect(s.propose("org-cmd-6")).rejects.toMatchObject({
      code: "PRIVY_INVALID_RESPONSE",
    });
    wallet.additional_signers = [];

    for (const [field, value] of [
      ["authorization_threshold", 0],
      ["authorization_threshold", "2"],
      ["user_ids", [""]],
      ["id", "kq-other"],
      ["authorization_keys", [{ display_name: null }]],
    ] as const) {
      const saved = { ...quorum };
      Object.assign(quorum, { [field]: value });
      await expect(s.propose("org-cmd-6"), field).rejects.toMatchObject({
        code: "PRIVY_INVALID_RESPONSE",
        message: "Privy returned an invalid key quorum.",
      });
      Object.assign(quorum, saved);
    }
    // Only the proposal with the configured signers wrote anything (its intent).
    expect(afterProposal - before).toBe(1);
    expect(posts()).toBe(afterProposal);
  });

  it("refuses a quorum-owned wallet derived from another wallet (parent_wallet_id) before any signing", async () => {
    const s = await orgSetup({ users: 2 });
    seedWallet(s.api, s.key, s.authorizationKey.publicKeyDer, {
      external_id: s.externalId,
      owner_id: s.organization.keyQuorum.keyQuorumId,
      policy_ids: [s.organization.policyId],
      parent_wallet_id: "wallet-hd-root",
    });
    const before = s.api.calls("POST", /.*/u).length;
    for (const attempt of [() => s.onboard(), () => s.propose("org-cmd-d")]) {
      await expect(attempt()).rejects.toMatchObject({
        code: "WALLET_OWNERSHIP_MISMATCH",
        message:
          "The managed Privy wallet has no owner quorum, or its key was exported, imported or derived from another wallet.",
      });
    }
    // No wallet creation, raw signature, intent or JWT exchange.
    expect(s.api.calls("POST", /.*/u)).toHaveLength(before);
    expect(s.partyLedger.allocate).not.toHaveBeenCalled();
  });

  it("refuses an additional signer with its own policy override, and accepts one without (empty or absent)", async () => {
    const s = await orgSetup({ users: 2 });
    await s.onboard();
    const wallet = s.api.wallets[0]!;
    const withSigner = { ...s.wallet, additionalSignerIds: ["kq-y"] };
    const posts = () => s.api.calls("POST", /.*/u).length;
    const before = posts();

    wallet.additional_signers = [
      { signer_id: "kq-y", override_policy_ids: ["policy-other"] },
    ];
    await expect(s.propose("org-cmd-o1", withSigner)).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
      message:
        "The managed Privy wallet has an additional signer with its own policy override.",
    });
    for (const malformed of ["policy-other", [""], [42], {}]) {
      wallet.additional_signers = [
        { signer_id: "kq-y", override_policy_ids: malformed as never },
      ];
      await expect(
        s.propose("org-cmd-o1", withSigner),
        JSON.stringify(malformed),
      ).rejects.toMatchObject({
        code: "PRIVY_INVALID_RESPONSE",
        message: "Privy returned invalid managed-wallet metadata.",
      });
    }
    expect(posts()).toBe(before);

    wallet.additional_signers = [
      { signer_id: "kq-y", override_policy_ids: [] },
    ];
    await expect(s.propose("org-cmd-o2", withSigner)).resolves.toMatchObject({
      status: "pending",
    });
    wallet.additional_signers = [{ signer_id: "kq-y" }];
    await expect(s.propose("org-cmd-o3", withSigner)).resolves.toMatchObject({
      status: "pending",
    });
    // Each accepted proposal created its intent, nothing else.
    expect(posts()).toBe(before + 2);
  });

  it("2-of-2 quorum of the app's key and a user: the key approval and the member's approval execute the intent", async () => {
    const s = await orgSetup({ users: 1, appKeyMember: true });
    const [alice] = s.members as [FakeUser];
    const appKey = s.authorizationKey.publicKeyDer;
    await expect(s.onboard()).resolves.toMatchObject({ outcome: "created" });
    // The synchronous onboarding signature: alice's JWT and the app's key, which the core names as a member.
    expect(
      rawSignSigners(
        s.api.calls("POST", /^\/v1\/wallets\/[^/]+\/raw_sign$/u).at(-1),
        { app: appKey, alice: alice.publicKey },
      ).sort(),
    ).toEqual([["alice"], ["app"]]);
    s.authorizationContext.mockClear();

    const ticket = await pendingTicket(s.propose("org-cmd-k"));
    const authenticateBefore = s.api.calls(
      "POST",
      /^\/v1\/wallets\/authenticate$/u,
    ).length;
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...s.base("job"),
        ticket,
        approval: { authorizationKey: true },
      }),
    ).resolves.toMatchObject({
      status: "pending",
      approvals: [{ threshold: 2, approved: 1 }],
    });
    const authorizations = s.api.calls(
      "POST",
      /^\/v1\/intents\/[^/]+\/authorize$/u,
    );
    expect(authorizations).toHaveLength(1);
    // Exactly one authorization signature, the app key's, and no JWT exchange for it.
    expect(String(authorizations[0]?.body?.signature).split(",")).toHaveLength(
      1,
    );
    expect(s.api.intents.get(ticket.intentId)?.signers).toEqual(
      new Set([`key:${appKey}`]),
    );
    expect(s.api.calls("POST", /^\/v1\/wallets\/authenticate$/u)).toHaveLength(
      authenticateBefore,
    );
    expect(s.authorizationContext).toHaveBeenCalledTimes(1);
    expect(s.authorizationContext).toHaveBeenCalledWith("stage");
    expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();

    await expect(approve(s, ticket, alice)).resolves.toMatchObject({
      status: "executed",
      commandId: "org-cmd-k",
    });
    expect(s.api.intents.get(ticket.intentId)?.signers).toEqual(
      new Set([`key:${appKey}`, alice.userId]),
    );
    expect(s.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    // The member's approval never used the app's key.
    expect(s.authorizationContext).toHaveBeenCalledTimes(1);
  });

  it("refuses the app key's approval with no /authorize request when the app's key is not a quorum member", async () => {
    const s = await orgSetup({ users: 2 });
    await s.onboard();
    const ticket = await pendingTicket(s.propose("org-cmd-k2"));
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...s.base("job"),
        ticket,
        approval: { authorizationKey: true },
      }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message:
        "The app's authorization key is not a member of the wallet's key quorum.",
    });
    expect(s.api.calls("POST", /\/authorize$/u)).toHaveLength(0);
    expect(s.authorizationContext).not.toHaveBeenCalled();
    expect(s.api.intents.get(ticket.intentId)?.status).toBe("pending");
  });

  it("reads flat authorization_details entries: users and keys by signed_at, nested quorums by threshold_met", async () => {
    const s = await orgSetup({ users: 1 });
    await s.onboard();
    const ticket = await pendingTicket(s.propose("org-cmd-f"));
    s.api.state.transformIntent = (intent) => ({
      ...intent,
      authorization_details: [
        {
          threshold: 2,
          members: [
            { type: "user", user_id: "did:privy:a", signed_at: 1_700_000_000 },
            { type: "key", public_key: "pk-1", signed_at: null },
            { type: "user", user_id: "did:privy:b", signed_at: null },
          ],
        },
        {
          threshold: 2,
          members: [
            { type: "key_quorum", key_quorum_id: "kq-a", threshold_met: true },
            { type: "key_quorum", key_quorum_id: "kq-b", threshold_met: false },
            { type: "key", public_key: "pk-2", signed_at: 1_700_000_001 },
          ],
        },
        {
          threshold: 1,
          members: [
            { type: "key_quorum", key_quorum_id: "kq-c", threshold_met: false },
            { type: "user", user_id: "did:privy:c", signed_at: null },
          ],
        },
      ],
    });
    const expected = [
      { threshold: 2, approved: 1 },
      { threshold: 2, approved: 2 },
      { threshold: 1, approved: 0 },
    ];
    const record = await s.privy.getIntent!({ intentId: ticket.intentId });
    expect(record.intentType).toBe("RAW_SIGN");
    expect(record.intentType === "RAW_SIGN" && record.approvals).toEqual([
      {
        threshold: 2,
        approved: 1,
        signedUserIds: ["did:privy:a"],
        signedAuthorizationPublicKeysDer: [],
      },
      {
        threshold: 2,
        approved: 2,
        signedUserIds: [],
        signedAuthorizationPublicKeysDer: ["pk-2"],
      },
      {
        threshold: 1,
        approved: 0,
        signedUserIds: [],
        signedAuthorizationPublicKeysDer: [],
      },
    ]);
    await expect(
      resumeCantonPrivyOrganizationTransaction({ ...s.base("job"), ticket }),
    ).resolves.toMatchObject({ status: "pending", approvals: expected });
  });

  it("counts a nested quorum that lists its members against its threshold, one when it names none", async () => {
    const s = await orgSetup({ users: 1 });
    await s.onboard();
    const ticket = await pendingTicket(s.propose("org-cmd-n"));
    s.api.state.transformIntent = (intent) => ({
      ...intent,
      authorization_details: [
        {
          threshold: 3,
          members: [
            // No threshold: one signed member is enough.
            {
              type: "key_quorum",
              key_quorum_id: "kq-d",
              members: [
                { type: "user", user_id: "did:privy:d1", signed_at: 1 },
                { type: "user", user_id: "did:privy:d2", signed_at: null },
              ],
            },
            // Threshold 2 with one signature: not met.
            {
              type: "key_quorum",
              key_quorum_id: "kq-e",
              threshold: 2,
              members: [
                { type: "user", user_id: "did:privy:e1", signed_at: 2 },
                { type: "key", public_key: "pk-e", signed_at: null },
              ],
            },
            // Threshold 2 with two signatures: met.
            {
              type: "key_quorum",
              key_quorum_id: "kq-f",
              threshold: 2,
              members: [
                { type: "user", user_id: "did:privy:f1", signed_at: 3 },
                { type: "key", public_key: "pk-f", signed_at: 4 },
              ],
            },
            // No threshold and nobody signed: not met.
            {
              type: "key_quorum",
              key_quorum_id: "kq-g",
              members: [
                { type: "user", user_id: "did:privy:g1", signed_at: null },
              ],
            },
          ],
        },
      ],
    });
    const record = await s.privy.getIntent!({ intentId: ticket.intentId });
    // A nested quorum names nobody: its members are not the wallet's.
    expect(record.intentType === "RAW_SIGN" && record.approvals).toEqual([
      {
        threshold: 3,
        approved: 2,
        signedUserIds: [],
        signedAuthorizationPublicKeysDer: [],
      },
    ]);
  });

  it("reads a quorum of exactly one authorization key as a single-key owner, so a keyQuorum wallet refuses it (fail-safe)", async () => {
    const s = await orgSetup({ users: 1 });
    await s.onboard();
    s.api.quorums.set("kq-1", {
      id: "kq-1",
      authorization_keys: [
        {
          public_key: s.authorizationKey.publicKeyDer,
          display_name: null,
        },
      ],
      authorization_threshold: 1,
      display_name: null,
      user_ids: [],
    });
    const before = s.api.calls("POST", /.*/u).length;
    await expect(
      s.propose("org-cmd-7", {
        ...s.wallet,
        keyQuorum: {
          keyQuorumId: "kq-1",
          threshold: 1,
          userIds: [],
          authorizationPublicKeysDer: [s.authorizationKey.publicKeyDer],
        },
      }),
    ).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
      message:
        "The organization wallet is not owned by the expected key quorum.",
    });
    expect(s.api.calls("POST", /.*/u)).toHaveLength(before);
  });

  it("authorizeIntent takes exactly one of authorizationKeyRef and userJwt, refused before any request", async () => {
    const s = await orgSetup({ users: 1 });
    const before = s.api.requests.length;
    for (const input of [
      { intentId: "intent-1" },
      {
        intentId: "intent-1",
        authorizationKeyRef: "stage",
        userJwt: s.members[0]!.jwt,
      },
      { intentId: "intent-1", userJwt: "" },
    ]) {
      const error = await s.privy.authorizeIntent!(input).catch(
        (caught: unknown) => caught,
      );
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect(error).toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
      expectNoSecrets(error, [s.members[0]!.jwt]);
    }
    await expect(
      s.privy.authorizeIntent!({
        intentId: "intent-1",
        authorizationKeyRef: "other",
      }),
    ).rejects.toMatchObject({ code: "AUTHORIZATION_KEY_UNAVAILABLE" });
    expect(s.api.requests).toHaveLength(before);
  });

  it("a quorum raw sign with no approvals, an unknown key reference or malformed approvals is refused before any request", async () => {
    const s = await orgSetup({ users: 1 });
    await s.onboard();
    const before = s.api.requests.length;
    const sign = (quorum: unknown) =>
      s.privy.rawSign({
        walletId: "wallet-3",
        authorizationKeyRef: "stage",
        payloadHex: "ab".repeat(34),
        idempotencyKey: "idem-1",
        expiresAtMs: Date.now() + 60_000,
        quorum: quorum as {
          authorizationKeyRefs: string[];
          userJwts: string[];
        },
      });
    await expect(
      sign({ authorizationKeyRefs: [], userJwts: [] }),
    ).rejects.toMatchObject({ code: "QUORUM_APPROVALS_INSUFFICIENT" });
    await expect(
      sign({ authorizationKeyRefs: ["other"], userJwts: [s.members[0]!.jwt] }),
    ).rejects.toMatchObject({ code: "AUTHORIZATION_KEY_UNAVAILABLE" });
    for (const quorum of [
      {},
      { authorizationKeyRefs: [], userJwts: [""] },
      { authorizationKeyRefs: "stage", userJwts: [] },
    ]) {
      await expect(sign(quorum)).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
      });
    }
    expect(s.api.requests).toHaveLength(before);
    expect(s.authorizationContext).toHaveBeenCalledTimes(1);
    expect(s.authorizationContext).toHaveBeenCalledWith("other");
  });

  it("the synchronous quorum raw sign sends exactly the given user_jwts, and the app's key only when the core names it", async () => {
    const s = await orgSetup({ users: 2 });
    const [alice, bob] = s.members as [FakeUser, FakeUser];
    await s.onboard();
    const sign = (quorum: {
      authorizationKeyRefs: string[];
      userJwts: string[];
    }) =>
      s.privy.rawSign({
        walletId: "wallet-3",
        authorizationKeyRef: "stage",
        payloadHex: "cd".repeat(34),
        idempotencyKey: `idem-${String(s.api.requests.length)}`,
        expiresAtMs: Date.now() + 60_000,
        quorum,
      });
    // One member of a 2-of-2: Privy refuses; the app's key is never added.
    const before = s.api.requests.length;
    await expect(
      sign({ authorizationKeyRefs: [], userJwts: [alice.jwt] }),
    ).rejects.toMatchObject({
      code: "PRIVY_UNAVAILABLE",
      safeContext: { privyStatus: 401 },
    });
    const refused = s.api.requests
      .slice(before)
      .filter((request) => request.path.endsWith("/raw_sign"));
    expect(refused).toHaveLength(1);
    expect(
      refused[0]?.headers.get("privy-authorization-signature")?.split(","),
    ).toHaveLength(1);
    const memberKeys = {
      app: s.authorizationKey.publicKeyDer,
      alice: alice.publicKey,
      bob: bob.publicKey,
    };
    // That one signature is alice's key, never bob's (named in the onboarding) or the app's.
    expect(rawSignSigners(refused[0], memberKeys)).toEqual([["alice"]]);
    expect(s.authorizationContext).not.toHaveBeenCalled();

    // A quorum of the app's key and alice (2-of-2): the key reference the core names and alice's JWT, merged.
    s.api.quorums.set("kq-1", {
      ...s.api.quorums.get("kq-1")!,
      authorization_keys: [
        {
          public_key: s.authorizationKey.publicKeyDer,
          display_name: null,
        },
      ],
      user_ids: [alice.userId],
    });
    const signed = await sign({
      authorizationKeyRefs: ["stage"],
      userJwts: [alice.jwt],
    });
    expect(signed.signatureHex).toMatch(/^0x[0-9a-f]{128}$/u);
    const last = s.api.calls("POST", /\/raw_sign$/u).at(-1);
    expect(
      last?.headers.get("privy-authorization-signature")?.split(","),
    ).toHaveLength(2);
    expect(s.authorizationContext).toHaveBeenCalledTimes(1);
    expect(s.authorizationContext).toHaveBeenCalledWith("stage");
    // Each signature verifies against exactly one member key: the app's and alice's, never bob's. (@privy-io/node caches
    // a JWT's exchanged key, so the authenticate requests alone could not show this.)
    expect(rawSignSigners(last, memberKeys).sort()).toEqual([
      ["alice"],
      ["app"],
    ]);
  });

  describe("never surfaces a JWT, the app secret or Privy's error body", () => {
    for (const route of [
      "authenticate",
      "intent-create",
      "intent-get",
      "authorize",
    ] as const) {
      it(`a failure on ${route}`, async () => {
        // The party proposal: no member's JWT was exchanged before, so the approval exchanges it.
        const s = await orgSetup({ users: 1 });
        const [alice] = s.members as [FakeUser];
        await createCantonPrivyOrganizationWallet({ wallet: s.wallet });
        const party = () =>
          proposeCantonPrivyOrganizationParty({
            wallet: s.wallet,
            audience: AUDIENCE,
            backend: s.backend,
            auth: { userId: alice.userId },
            ttlMs: HOUR,
            partyHint: "acme",
          });
        const pending = route === "intent-create" ? undefined : await party();
        const echoed: string[] = [alice.jwt, alice.privateKey, APP_SECRET];
        s.api.state.override = (request) => {
          const matches =
            route === "authenticate"
              ? request.path === "/v1/wallets/authenticate"
              : route === "intent-create"
                ? request.path.startsWith("/v1/intents/wallets/")
                : route === "intent-get"
                  ? request.method === "GET" &&
                    request.path.startsWith("/v1/intents/")
                  : request.path.endsWith("/authorize");
          if (!matches) return undefined;
          const echo = [
            ...echoed,
            request.headers.get("authorization") ?? "",
            JSON.stringify(request.body ?? {}),
          ];
          echoed.push(...echo.filter((value) => value.length > 8));
          return json(500, { error: echo.join(" "), message: echo });
        };
        const run = async () => {
          if (pending === undefined) return party();
          if (pending.status !== "pending") throw new Error("not pending");
          return approveCantonPrivyOrganizationParty({
            wallet: s.wallet,
            audience: AUDIENCE,
            backend: s.backend,
            auth: { userId: alice.userId },
            ticket: pending.ticket,
            approval: s.approvalOf(alice),
          });
        };
        const error = await run().catch((caught: unknown) => caught);
        expect(error).toBeInstanceOf(CantonPrivyError);
        expect(error).toMatchObject({
          code: "PRIVY_UNAVAILABLE",
          retryable: true,
          safeContext: { privyStatus: 500 },
        });
        expect((error as CantonPrivyError).cause).toBeUndefined();
        for (const text of [JSON.stringify(error), String(error)]) {
          expect(text).not.toContain(alice.jwt);
          expect(text).not.toContain(APP_SECRET);
        }
        expectNoSecrets(error, [
          btoa(`${APP_ID}:${APP_SECRET}`),
          ...echoed.filter((value) => value.length > 8),
        ]);
        expect(s.partyLedger.allocate).not.toHaveBeenCalled();
      });
    }

    it("a failing synchronous quorum signature", async () => {
      const s = await orgSetup({ users: 2 });
      const [alice, bob] = s.members as [FakeUser, FakeUser];
      s.api.state.override = (request) =>
        request.path.endsWith("/raw_sign")
          ? json(401, { error: `${alice.jwt} ${bob.jwt} ${APP_SECRET}` })
          : undefined;
      const error = await s.onboard().catch((caught: unknown) => caught);
      expect(error).toMatchObject({
        code: "PRIVY_UNAVAILABLE",
        phase: "raw-sign",
        safeContext: { privyStatus: 401 },
      });
      expectNoSecrets(error, [alice.jwt, bob.jwt, APP_SECRET]);
    });
  });
});

/** The raw intent Privy answers (`GET /v1/intents/:id`), as the fake renders it. */
async function rawIntent(s: OrgEnv, intentId: string) {
  return (await s.client.intents().get(intentId)) as unknown as {
    readonly status: string;
    readonly authorization_details: readonly Record<string, unknown>[];
  };
}

/** Marks a pending intent executed by `signers` (Privy user IDs, verbatim), with the wallet's real signature. */
async function forceExecuted(
  s: OrgEnv,
  ticket: CantonPrivyOrganizationTicket,
  signers: readonly string[],
) {
  const intent = s.api.intents.get(ticket.intentId)!;
  for (const signer of signers) intent.signers.add(signer);
  intent.status = "executed";
  intent.signatureHex = `0x${await s.key.signHex(ticket.prepared.payloadHex)}`;
}

describe("approvals over Privy's live intent shape (DevNet, 30 November 2026)", () => {
  it("renders the live shape: one entry { threshold, members, display_name }, user_id without did:privy:, signed_at number or null, no threshold_met", async () => {
    const s = await orgSetup({ users: 2 });
    const [alice, bob] = s.members as [FakeUser, FakeUser];
    await s.onboard();
    const ticket = await pendingTicket(s.propose("live-shape-1"));
    await approve(s, ticket, alice);
    const intent = await rawIntent(s, ticket.intentId);
    expect(intent.authorization_details).toHaveLength(1);
    const [entry] = intent.authorization_details as [Record<string, unknown>];
    expect(Object.keys(entry).sort()).toEqual([
      "display_name",
      "members",
      "threshold",
    ]);
    expect(entry).toMatchObject({
      threshold: 2,
      members: [
        { type: "user", user_id: "alice", signed_at: expect.any(Number) },
        { type: "user", user_id: "bob", signed_at: null },
      ],
    });
    for (const member of entry["members"] as Record<string, unknown>[]) {
      expect(Object.keys(member).sort()).toEqual([
        "signed_at",
        "type",
        "user_id",
      ]);
    }
    // The quorum's own user IDs carry the prefix.
    expect(s.api.quorums.get("kq-1")?.user_ids).toEqual([
      alice.userId,
      bob.userId,
    ]);
    await expect(
      s.privy.getIntent!({ intentId: ticket.intentId }),
    ).resolves.toMatchObject({
      approvals: [
        {
          threshold: 2,
          approved: 1,
          signedUserIds: ["alice"],
          signedAuthorizationPublicKeysDer: [],
        },
      ],
    });
  });

  it("1-of-1: the member's approval executes, though Privy names them without did:privy: and the quorum with it", async () => {
    const s = await orgSetup({ users: 1 });
    const [alice] = s.members as [FakeUser];
    await s.onboard();
    const ticket = await pendingTicket(s.propose("live-1of1"));
    await expect(approve(s, ticket, alice)).resolves.toMatchObject({
      status: "executed",
      commandId: "live-1of1",
    });
    const intent = await rawIntent(s, ticket.intentId);
    expect(intent.authorization_details[0]).toMatchObject({
      members: [{ type: "user", user_id: "alice" }],
    });
    expect(s.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("1-of-2: one approval executes while the other member's signed_at stays null", async () => {
    const s = await orgSetup({ users: 2, threshold: 1 });
    const [alice] = s.members as [FakeUser, FakeUser];
    await s.onboard();
    const ticket = await pendingTicket(s.propose("live-1of2"));
    await expect(approve(s, ticket, alice)).resolves.toMatchObject({
      status: "executed",
      commandId: "live-1of2",
    });
    const intent = await rawIntent(s, ticket.intentId);
    expect(intent).toMatchObject({
      status: "executed",
      authorization_details: [
        {
          threshold: 1,
          members: [
            { user_id: "alice", signed_at: expect.any(Number) },
            { user_id: "bob", signed_at: null },
          ],
        },
      ],
    });
    expect(s.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("2-of-2: pending at one approval, executing at two", async () => {
    const s = await orgSetup({ users: 2 });
    const [alice, bob] = s.members as [FakeUser, FakeUser];
    await s.onboard();
    const ticket = await pendingTicket(s.propose("live-2of2"));
    await expect(approve(s, ticket, alice)).resolves.toMatchObject({
      status: "pending",
      approvals: [{ threshold: 2, approved: 1 }],
    });
    expect((await rawIntent(s, ticket.intentId)).status).toBe("pending");
    expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    await expect(approve(s, ticket, bob)).resolves.toMatchObject({
      status: "executed",
      commandId: "live-2of2",
    });
    expect(s.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("never counts a signer who is not a current member (removed, or never one), nor one member twice in both forms", async () => {
    const s = await orgSetup({ users: 2 });
    const [alice, bob] = s.members as [FakeUser, FakeUser];
    const carol = await s.api.addUser("carol");
    await s.onboard();
    // Privy reports Alice (a member) and Carol (not a member) as signers of a 2-of-2: one current member.
    const removed = await pendingTicket(s.propose("live-removed"));
    await forceExecuted(s, removed, [alice.userId, carol.userId]);
    expect(
      (await rawIntent(s, removed.intentId)).authorization_details[0],
    ).toMatchObject({
      members: [
        { user_id: "alice", signed_at: expect.any(Number) },
        { user_id: "bob", signed_at: null },
        { user_id: carol.userId, signed_at: expect.any(Number) },
      ],
    });
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...s.base("job"),
        ticket: removed,
      }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
    // Alice named in both forms (did:privy:alice and alice) is still one approval of two.
    const twice = await pendingTicket(s.propose("live-twice"));
    await forceExecuted(s, twice, [alice.userId, "alice"]);
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...s.base("job"),
        ticket: twice,
      }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
    expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    // Both current members (Privy's unprefixed form) execute.
    const both = await pendingTicket(s.propose("live-both"));
    await forceExecuted(s, both, [alice.userId, bob.userId]);
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...s.base("job"),
        ticket: both,
      }),
    ).resolves.toMatchObject({ status: "executed", commandId: "live-both" });
  });

  it("refuses a member removed from Privy's quorum who approves an intent opened before the change (Privy's 400), and the intent stays pending", async () => {
    const s = await orgSetup({ users: 2, threshold: 1 });
    const [alice, bob] = s.members as [FakeUser, FakeUser];
    await s.onboard();
    const ticket = await pendingTicket(s.propose("live-removed-at-privy"));
    // Bob leaves the quorum at Privy; Privy does not close the open intent.
    s.api.quorums.get("kq-1")!.user_ids = [alice.userId];
    const error = await s.privy.authorizeIntent!({
      intentId: ticket.intentId,
      userJwt: bob.jwt,
    }).catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: "PRIVY_UNAVAILABLE",
      retryable: false,
      safeContext: { privyStatus: 400 },
    });
    expect(s.api.intents.get(ticket.intentId)?.status).toBe("pending");
    expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("accepts the app's quorum declared in either form: user IDs with or without did:privy:", async () => {
    const s = await orgSetup({ users: 2 });
    const [alice, bob] = s.members as [FakeUser, FakeUser];
    await s.onboard();
    const bare = (id: string) => id.replace(/^did:privy:/u, "");
    const wallet: ServerWalletConfig = {
      ...s.wallet,
      keyQuorum: {
        ...s.wallet.keyQuorum!,
        userIds: s.wallet.keyQuorum!.userIds.map(bare),
      },
    };
    const ticket = await pendingTicket(s.propose("live-bare", wallet));
    const approveAs = (member: FakeUser, userId: string) =>
      approveCantonPrivyOrganizationTransaction({
        ...s.base(member.userId, wallet),
        ticket,
        approval: { userId, jwt: member.jwt },
      });
    await expect(approveAs(alice, bare(alice.userId))).resolves.toMatchObject({
      status: "pending",
      approvals: [{ threshold: 2, approved: 1 }],
    });
    await expect(approveAs(bob, bob.userId)).resolves.toMatchObject({
      status: "executed",
      commandId: "live-bare",
    });
  });

  it("refuses a declared quorum naming one user in both forms, before any Privy write", async () => {
    const s = await orgSetup({ users: 2 });
    const [alice] = s.members as [FakeUser, FakeUser];
    await s.onboard();
    const before = s.api.requests.length;
    const wallet: ServerWalletConfig = {
      ...s.wallet,
      keyQuorum: {
        ...s.wallet.keyQuorum!,
        userIds: [alice.userId, alice.userId.replace(/^did:privy:/u, "")],
      },
    };
    await expect(s.propose("live-dup", wallet)).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    expect(
      s.api.requests.slice(before).filter((r) => r.method !== "GET"),
    ).toEqual([]);
  });

  it("reads signed_at null and absent alike, and never reads threshold_met for the owner quorum", async () => {
    const s = await orgSetup({ users: 2 });
    await s.onboard();
    const ticket = await pendingTicket(s.propose("live-reader"));
    s.api.state.transformIntent = (intent) => ({
      ...intent,
      authorization_details: [
        {
          threshold: 2,
          // A threshold_met on the entry (never seen live) is ignored: only signed_at counts.
          threshold_met: true,
          display_name: "Acme",
          members: [
            { type: "user", user_id: "alice", signed_at: 1_700_000_000_500 },
            { type: "user", user_id: "bob" },
          ],
        },
      ],
    });
    await expect(
      s.privy.getIntent!({ intentId: ticket.intentId }),
    ).resolves.toMatchObject({
      approvals: [
        {
          threshold: 2,
          approved: 1,
          signedUserIds: ["alice"],
        },
      ],
    });
    await expect(
      resumeCantonPrivyOrganizationTransaction({ ...s.base("job"), ticket }),
    ).resolves.toMatchObject({
      status: "pending",
      approvals: [{ threshold: 2, approved: 1 }],
    });
  });
});

describe("Privy refusals as seen on DevNet", () => {
  it("reports a raw-sign intent Privy failed with a 400 action (its policy refusing the signature) as PRIVY_POLICY_DENIED, not transient", async () => {
    const s = await orgSetup({ users: 1 });
    await s.onboard();
    const ticket = await pendingTicket(s.propose("policy-refused"));
    const intent = s.api.intents.get(ticket.intentId)!;
    intent.status = "failed";
    intent.failedStatusCode = 400;
    await expect(
      s.privy.getIntent!({ intentId: ticket.intentId }),
    ).resolves.toMatchObject({ status: "failed", actionStatusCode: 400 });
    const error = await resumeCantonPrivyOrganizationTransaction({
      ...s.base("job"),
      ticket,
    }).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(CantonPrivyError);
    expect(error).toMatchObject({
      code: "PRIVY_POLICY_DENIED",
      category: "not-allowed",
      outcome: "not-submitted",
      retryable: false,
      safeContext: { intentStatus: "failed", privyStatus: 400 },
    });
    expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("keeps any other failed intent PRIVY_SIGNING_FAILED", async () => {
    const s = await orgSetup({ users: 1 });
    await s.onboard();
    const ticket = await pendingTicket(s.propose("privy-failed"));
    const intent = s.api.intents.get(ticket.intentId)!;
    intent.status = "failed";
    intent.failedStatusCode = 500;
    await expect(
      resumeCantonPrivyOrganizationTransaction({ ...s.base("job"), ticket }),
    ).rejects.toMatchObject({
      code: "PRIVY_SIGNING_FAILED",
      retryable: false,
      safeContext: { intentStatus: "failed", privyStatus: 500 },
    });
  });

  it("reports a synchronous raw sign Privy refuses with 400 as PRIVY_POLICY_DENIED", async () => {
    const s = await orgSetup({ users: 1 });
    await s.onboard();
    s.api.state.override = (request) =>
      /^\/v1\/wallets\/[^/]+\/raw_sign$/u.test(request.path)
        ? json(400, { error: "Policy violation" })
        : undefined;
    await expect(
      s.privy.rawSign({
        walletId: "wallet-3",
        authorizationKeyRef: "stage",
        payloadHex: "ab".repeat(34),
        idempotencyKey: "idem-policy",
        expiresAtMs: Date.now() + 60_000,
        quorum: { authorizationKeyRefs: [], userJwts: [s.members[0]!.jwt] },
      }),
    ).rejects.toMatchObject({
      code: "PRIVY_POLICY_DENIED",
      phase: "raw-sign",
      retryable: false,
      outcome: "not-submitted",
      safeContext: { privyStatus: 400 },
    });
  });

  it("rejects an intent with an empty JSON body (Privy answers 415 without one), and maps a 415 as a request-shape bug", async () => {
    const s = await orgSetup({ users: 1 });
    await s.onboard();
    const ticket = await pendingTicket(s.propose("reject-body"));
    await expect(
      s.privy.rejectIntent!({ intentId: ticket.intentId }),
    ).resolves.toMatchObject({ status: "rejected" });
    const [reject] = s.api.calls("POST", /^\/v1\/intents\/[^/]+\/reject$/u);
    expect(reject?.headers.get("content-type")).toMatch(/^application\/json/u);
    expect(reject?.body).toEqual({});

    const other = await pendingTicket(s.propose("reject-415"));
    s.api.state.override = (request) =>
      request.path.endsWith("/reject")
        ? json(415, { error: "Unsupported media type" })
        : undefined;
    await expect(
      s.privy.rejectIntent!({ intentId: other.intentId }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      category: "schema",
      outcome: "not-submitted",
      retryable: false,
      safeContext: { privyStatus: 415 },
    });
  });

  it("never requests an intent expiry more than 72 hours away, and maps Privy's 400 on intent creation as invalid input", async () => {
    const s = await orgSetup({ users: 1 });
    await s.onboard();
    const before = s.api.requests.length;
    const tooFar = Date.now() + 72 * HOUR + 60_000;
    await expect(
      s.privy.createRawSignIntent!({
        walletId: "wallet-3",
        payloadHex: "ab".repeat(34),
        idempotencyKey: "idem-expiry",
        expiresAtMs: tooFar,
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    await expect(
      s.privy.createKeyQuorumUpdateIntent!({
        keyQuorumId: "kq-1",
        threshold: 1,
        userIds: [s.members[0]!.userId],
        authorizationPublicKeysDer: [],
        expiresAtMs: tooFar,
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    expect(s.api.requests).toHaveLength(before);
    // 72 hours exactly is what Privy honoured on DevNet; an expiry set on a clock up to 30 seconds ahead passes too.
    const longest = Date.now() + 72 * HOUR - 1_000;
    await expect(
      s.privy.createRawSignIntent!({
        walletId: "wallet-3",
        payloadHex: "ab".repeat(34),
        idempotencyKey: "idem-expiry",
        expiresAtMs: longest,
      }),
    ).resolves.toMatchObject({ status: "pending", expiresAtMs: longest });
    const skewed = Date.now() + 72 * HOUR + 20_000;
    await expect(
      s.privy.createRawSignIntent!({
        walletId: "wallet-3",
        payloadHex: "ab".repeat(34),
        idempotencyKey: "idem-expiry-skewed",
        expiresAtMs: skewed,
      }),
    ).resolves.toMatchObject({ status: "pending", expiresAtMs: skewed });
    await expect(
      s.privy.createKeyQuorumUpdateIntent!({
        keyQuorumId: "kq-1",
        threshold: 1,
        userIds: [s.members[0]!.userId],
        authorizationPublicKeysDer: [],
        expiresAtMs: skewed,
      }),
    ).resolves.toMatchObject({ status: "pending", expiresAtMs: skewed });

    s.api.state.override = (request) =>
      request.path.startsWith("/v1/intents/wallets/")
        ? json(400, { error: "Invalid request expiry" })
        : undefined;
    await expect(
      s.privy.createRawSignIntent!({
        walletId: "wallet-3",
        payloadHex: "ab".repeat(34),
        idempotencyKey: "idem-expiry",
        expiresAtMs: Date.now() + HOUR,
      }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      outcome: "not-submitted",
      retryable: false,
      safeContext: { privyStatus: 400 },
    });
  });

  it("opens a party proposal at the full 72 hours when the backend's clock runs a few seconds ahead", async () => {
    const s = await orgSetup({ users: 1, backendClockAheadMs: 5_000 });
    const [alice] = s.members as [FakeUser];
    await createCantonPrivyOrganizationWallet({ wallet: s.wallet });
    const before = Date.now();
    const party = await proposeCantonPrivyOrganizationParty({
      wallet: s.wallet,
      audience: AUDIENCE,
      backend: s.backend,
      auth: { userId: alice.userId },
      ttlMs: 72 * HOUR,
      partyHint: "acme",
    });
    expect(party).toMatchObject({
      status: "pending",
      approvals: [{ threshold: 1, approved: 0 }],
    });
    const [intent] = s.api.calls("POST", /^\/v1\/intents\/wallets\//u);
    // The expiry was set on the backend's clock, past 72 hours from the app server's.
    expect(Number(intent?.headers.get("privy-request-expiry"))).toBeGreaterThan(
      before + 72 * HOUR,
    );
  });
});

describe("organization signers over a fake Privy API", () => {
  /** A 2-of-2 quorum of Alice and Bob, onboarded, and Carol, a Privy user who is not a member yet. */
  async function signersSetup() {
    const s = await orgSetup({ users: 2 });
    await s.onboard();
    const carol = await s.api.addUser("carol");
    const at = Date.now();
    const signers = (keyQuorum = s.wallet.keyQuorum!) => ({
      wallet: { ...s.wallet, keyQuorum },
      authorizeActor: () => true,
      now: () => at,
    });
    return { ...s, carol, at, signers };
  }

  it("proposes a signers change at the full 72 hours when the app's clock runs a few seconds ahead of the adapter's", async () => {
    const s = await signersSetup();
    const [alice, bob] = s.members as [FakeUser, FakeUser];
    const ahead = Date.now() + 5_000;
    const proposed = await proposeCantonPrivyOrganizationSigners({
      ...s.signers(),
      now: () => ahead,
      to: {
        threshold: 2,
        userIds: [alice.userId, bob.userId, s.carol.userId],
        authorizationPublicKeysDer: [],
      },
      ttlMs: 72 * HOUR,
    });
    expect(proposed).toMatchObject({
      status: "pending",
      expiresAtMs: ahead + 72 * HOUR,
    });
  });

  it("2-of-2 to 2-of-3: proposes the whole end state, both members approve with their tokens, and the wallet reads back as the new quorum", async () => {
    const s = await signersSetup();
    const [alice, bob] = s.members as [FakeUser, FakeUser];
    const transaction = await pendingTicket(s.propose("org-cmd-signers"));
    const to = {
      threshold: 2,
      userIds: [alice.userId, bob.userId, s.carol.userId],
      authorizationPublicKeysDer: [],
    };
    const proposed = await proposeCantonPrivyOrganizationSigners({
      ...s.signers(),
      to,
      ttlMs: HOUR,
    });
    if (proposed.status !== "pending") throw new Error("not pending");
    const { ticket } = proposed;
    const [patch] = s.api.calls("PATCH", /^\/v1\/intents\/key_quorums\//u);
    expect(patch?.path).toBe("/v1/intents/key_quorums/kq-1");
    // The whole end state, never display_name (the organization's suffix lives there).
    expect(patch?.body).toEqual({
      authorization_threshold: 2,
      user_ids: [alice.userId, bob.userId, s.carol.userId],
      public_keys: [],
      key_quorum_ids: [],
    });
    expect(patch?.headers.get("privy-request-expiry")).toBe(
      String(s.at + HOUR),
    );
    expect(proposed.expiresAtMs).toBe(s.at + HOUR);

    // A token Privy does not accept is its 401, without the token.
    const unknownJwt = "eyJunknown.payload-unknown-0123456789.signature-x";
    const refused: unknown = await approveCantonPrivyOrganizationSigners({
      ...s.signers(),
      ticket,
      approval: { userId: alice.userId, jwt: unknownJwt },
    }).catch((error: unknown) => error);
    expect(refused).toMatchObject({ code: "PRIVY_UNAVAILABLE" });
    expectNoSecrets(refused, [unknownJwt, alice.jwt, bob.jwt, APP_SECRET]);

    await expect(
      approveCantonPrivyOrganizationSigners({
        ...s.signers(),
        ticket,
        approval: s.approvalOf(alice),
      }),
    ).resolves.toMatchObject({
      status: "pending",
      approvals: [{ threshold: 2, approved: 1 }],
    });
    const adopted = await approveCantonPrivyOrganizationSigners({
      ...s.signers(),
      ticket,
      approval: s.approvalOf(bob),
    });
    expect(adopted).toEqual({
      status: "executed",
      ticket,
      keyQuorum: { keyQuorumId: "kq-1", ...to },
      supersededIntentIds: [transaction.intentId],
    });
    expect(s.api.quorums.get("kq-1")).toMatchObject({
      authorization_threshold: 2,
      user_ids: [alice.userId, bob.userId, s.carol.userId],
      authorization_keys: [],
    });
    const listed = s.api
      .calls("GET", /^\/v1\/intents$/u)
      .map((request) => request.search.get("resource_id"));
    expect(listed).toEqual([
      expect.any(String), // the wallet
      "kq-1",
      s.organization.policyId,
    ]);
    expect(s.api.intents.get(transaction.intentId)?.status).toBe("rejected");

    // The app stores the new quorum; Alice and Carol now approve a transaction, which executes.
    const wallet = {
      ...s.wallet,
      keyQuorum:
        adopted.status === "executed" ? adopted.keyQuorum : s.wallet.keyQuorum!,
    };
    await expect(
      resumeCantonPrivyOrganizationSigners({
        ...s.signers(wallet.keyQuorum),
        ticket,
      }),
    ).resolves.toMatchObject({ status: "executed", supersededIntentIds: [] });
    const next = await pendingTicket(s.propose("org-cmd-after", wallet));
    for (const member of [alice, s.carol]) {
      await approveCantonPrivyOrganizationTransaction({
        ...s.base(member.userId, wallet),
        ticket: next,
        approval: s.approvalOf(member),
      });
    }
    expect(s.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("maps key-quorum intents strictly: a readable PATCH is an update; a delete, another field or another type is OTHER; an executed update needs a 2xx", async () => {
    const s = await signersSetup();
    const proposed = await proposeCantonPrivyOrganizationSigners({
      ...s.signers(),
      to: {
        threshold: 1,
        userIds: [s.members[0]!.userId, s.members[1]!.userId],
        authorizationPublicKeysDer: [],
      },
      ttlMs: HOUR,
    });
    const intentId = proposed.ticket.intentId;
    const read = () => s.privy.getIntent!({ intentId });
    await expect(read()).resolves.toEqual({
      intentId,
      intentType: "KEY_QUORUM",
      keyQuorumId: "kq-1",
      update: {
        threshold: 1,
        userIds: [s.members[0]!.userId, s.members[1]!.userId],
        authorizationPublicKeysDer: [],
        nestedKeyQuorumIds: [],
      },
      status: "pending",
      expiresAtMs: s.at + HOUR,
      createdAtMs: 1_700_000_000_000,
      approvals: [
        {
          threshold: 2,
          approved: 0,
          signedUserIds: [],
          signedAuthorizationPublicKeysDer: [],
        },
      ],
    });
    const other = (privyIntentType: string, resourceId = "kq-1") => ({
      intentId,
      intentType: "OTHER",
      privyIntentType,
      resourceId,
      status: "pending",
      expiresAtMs: s.at + HOUR,
      createdAtMs: 1_700_000_000_000,
    });
    for (const [label, transform, expected] of [
      [
        "a delete",
        (intent: Record<string, unknown>) => ({
          ...intent,
          request_details: { method: "DELETE", url: "u" },
        }),
        other("KEY_QUORUM"),
      ],
      [
        "an update with another field",
        (intent: Record<string, unknown>) => ({
          ...intent,
          request_details: {
            method: "PATCH",
            url: "u",
            body: { authorization_threshold: 1, owner_override: true },
          },
        }),
        other("KEY_QUORUM"),
      ],
      [
        "a malformed update",
        (intent: Record<string, unknown>) => ({
          ...intent,
          request_details: {
            method: "PATCH",
            url: "u",
            body: { user_ids: "did:privy:alice" },
          },
        }),
        other("KEY_QUORUM"),
      ],
      [
        "a wallet intent",
        (intent: Record<string, unknown>) => ({
          ...intent,
          intent_type: "WALLET",
          resource_id: "wallet-9",
        }),
        other("WALLET", "wallet-9"),
      ],
    ] as const) {
      s.api.state.transformIntent = transform;
      await expect(read(), label).resolves.toEqual(expected);
    }
    for (const [label, transform] of [
      [
        "executed with a 500",
        (intent: Record<string, unknown>) => ({
          ...intent,
          status: "executed",
          action_result: { status_code: 500, executed_at: 1 },
        }),
      ],
      [
        "executed without action_result",
        (intent: Record<string, unknown>) => ({
          ...intent,
          status: "executed",
        }),
      ],
      [
        "no resource",
        ({ resource_id: _resource, ...intent }: Record<string, unknown>) =>
          intent,
      ],
      [
        "no created_at",
        ({ created_at: _created, ...intent }: Record<string, unknown>) =>
          intent,
      ],
      [
        "no authorization_details (who approved)",
        ({
          authorization_details: _details,
          ...intent
        }: Record<string, unknown>) => intent,
      ],
      [
        "an executed_at that is not a number",
        (intent: Record<string, unknown>) => ({
          ...intent,
          status: "executed",
          action_result: { status_code: 200, executed_at: "later" },
        }),
      ],
    ] as const) {
      s.api.state.transformIntent = transform;
      await expect(read(), label).rejects.toMatchObject({
        code: "PRIVY_INVALID_RESPONSE",
      });
    }
  });

  it("an executed update that failed at Privy (non-2xx) is never adopted", async () => {
    const s = await signersSetup();
    const [alice, bob] = s.members as [FakeUser, FakeUser];
    const proposed = await proposeCantonPrivyOrganizationSigners({
      ...s.signers(),
      to: {
        threshold: 2,
        userIds: [alice.userId, bob.userId, s.carol.userId],
        authorizationPublicKeysDer: [],
      },
      ttlMs: HOUR,
    });
    s.api.state.transformIntent = (intent) =>
      intent.intent_type === "KEY_QUORUM" && intent.status === "executed"
        ? { ...intent, action_result: { status_code: 409, executed_at: 1 } }
        : intent;
    for (const member of [alice, bob]) {
      await approveCantonPrivyOrganizationSigners({
        ...s.signers(),
        ticket: proposed.ticket,
        approval: s.approvalOf(member),
      }).catch((error: unknown) => {
        expect(error).toMatchObject({ code: "PRIVY_INVALID_RESPONSE" });
      });
    }
    expect(s.api.calls("GET", /^\/v1\/intents$/u)).toHaveLength(0);
    expect(s.api.calls("POST", /\/reject$/u)).toHaveLength(0);
  });

  it("a non-RAW_SIGN intent behind a transaction ticket is SIGNER_PARTY_MISMATCH, with nothing approved, rejected or executed", async () => {
    const s = await orgSetup({ users: 1 });
    await s.onboard();
    const ticket = await pendingTicket(s.propose("org-cmd-rpc"));
    s.api.state.transformIntent = (intent) => ({
      ...intent,
      intent_type: "RPC",
    });
    await expect(
      s.privy.getIntent!({ intentId: ticket.intentId }),
    ).resolves.toMatchObject({ intentType: "OTHER", privyIntentType: "RPC" });
    for (const run of [
      () =>
        resumeCantonPrivyOrganizationTransaction({ ...s.base("job"), ticket }),
      () => approve(s, ticket, s.members[0]!),
      () =>
        rejectCantonPrivyOrganizationTransaction({ ...s.base("job"), ticket }),
    ]) {
      await expect(run()).rejects.toMatchObject({
        code: "SIGNER_PARTY_MISMATCH",
      });
    }
    expect(s.api.calls("POST", /\/(authorize|reject)$/u)).toHaveLength(0);
    expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("listIntents reads every page with the filters, and refuses more than 1,000 intents", async () => {
    const s = await signersSetup();
    for (const commandId of ["org-a", "org-b", "org-c"]) {
      await pendingTicket(s.propose(commandId));
    }
    s.api.state.pageSize = 1;
    const walletId = s.api.wallets[0]!.id;
    const records = await s.privy.listIntents!({
      resourceId: walletId,
      status: "pending",
      intentType: "RAW_SIGN",
    });
    expect(records.map((record) => record.intentType)).toEqual([
      "RAW_SIGN",
      "RAW_SIGN",
      "RAW_SIGN",
    ]);
    const lists = s.api.calls("GET", /^\/v1\/intents$/u);
    expect(lists).toHaveLength(3);
    expect(lists[0]?.search.get("resource_id")).toBe(walletId);
    expect(lists[0]?.search.get("status")).toBe("pending");
    expect(lists[0]?.search.get("intent_type")).toBe("RAW_SIGN");

    const intent = (index: number) => ({
      intent_id: `intent-${String(index)}`,
      intent_type: "WALLET",
      resource_id: "wallet-1",
      status: "pending",
      expires_at: 1,
    });
    const flood = createPrivyNodeServerWalletAdapter({
      client: {
        ...s.client,
        wallets: () => s.client.wallets(),
        keyQuorums: () => s.client.keyQuorums(),
        policies: () => s.client.policies(),
        intents: () => ({
          ...s.client.intents(),
          rawSign: s.client.intents().rawSign.bind(s.client.intents()),
          get: s.client.intents().get.bind(s.client.intents()),
          authorize: s.client.intents().authorize.bind(s.client.intents()),
          reject: s.client.intents().reject.bind(s.client.intents()),
          updateKeyQuorum: s.client
            .intents()
            .updateKeyQuorum.bind(s.client.intents()),
          async *list() {
            for (let index = 0; index <= 1_000; index += 1) {
              yield intent(index) as unknown as IntentResponse;
            }
          },
        }),
      },
      authorizationContext: s.authorizationContext,
    });
    await expect(
      flood.listIntents!({ resourceId: "wallet-1" }),
    ).rejects.toMatchObject({ code: "PRIVY_INVALID_RESPONSE" });
  });
});

describe("createPrivyNodeOrganizationQuorum", () => {
  async function quorumSetup() {
    const key = await createEd25519Key("acme");
    const api = createFakePrivyApi(key);
    const client = new PrivyClient({
      appId: APP_ID,
      appSecret: APP_SECRET,
      apiUrl: API_URL,
      fetch: api.fetch,
      maxRetries: 0,
      logLevel: "off",
    });
    const create = (
      overrides: Partial<
        Parameters<typeof createPrivyNodeOrganizationQuorum>[0]
      > = {},
    ) =>
      createPrivyNodeOrganizationQuorum({
        client,
        userIds: ["did:privy:alice", "did:privy:bob"],
        threshold: 2,
        organizationId: ORGANIZATION_ID,
        displayName: "Acme",
        policyName: "Acme canton signatures",
        ...overrides,
      });
    return { api, client, create };
  }

  it("refuses invalid input before any request", async () => {
    const s = await quorumSetup();
    for (const overrides of [
      { userIds: [] },
      { userIds: ["did:privy:alice", "did:privy:alice"] },
      // One user in both forms is one user named twice.
      { userIds: ["did:privy:alice", "alice"] },
      { policyRuleName: "x".repeat(51) },
      { policyRuleName: "" },
      { userIds: ["did:privy:alice", ""] },
      { userIds: [" did:privy:alice"] },
      { threshold: 0 },
      { threshold: 3 },
      { threshold: 1.5 },
      { displayName: "" },
      { displayName: "x".repeat(51) },
      { policyName: "x".repeat(101) },
      { policyName: "line\nbreak" },
      { keyQuorumId: " " },
      { client: {} as PrivyNodeClient },
      { organizationId: undefined },
      { organizationId: "" },
      { organizationId: 42 },
      { organizationId: " org-1" },
      { organizationId: "org\n1" },
      { organizationId: "o".repeat(257) },
    ]) {
      await expect(
        s.create(overrides as never),
        JSON.stringify(overrides),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(s.api.requests).toHaveLength(0);
    // The limits themselves are accepted; the name is shortened so the organization's suffix fits Privy's 50.
    const longest = await s.create({
      organizationId: "o".repeat(256),
      displayName: "x".repeat(50),
      policyName: "y".repeat(100),
    });
    expect(longest).toMatchObject({ keyQuorum: { threshold: 2 } });
    expect(longest.displayName).toMatch(/^x{37} · [A-Za-z0-9_-]{10}$/u);
    expect(longest.displayName).toHaveLength(50);
    // Never cut inside a character (a surrogate pair).
    const emoji = await s.create({
      organizationId: "org-emoji",
      displayName: "😀".repeat(25),
    });
    expect(emoji.displayName).toMatch(/^(😀){18} · [A-Za-z0-9_-]{10}$/u);
  });

  it("names the policy's rule within Privy's 50 characters: policyName shortened, or policyRuleName", async () => {
    const s = await quorumSetup();
    const policyName = `${"Acme Holdings International ".repeat(3)}signatures`;
    expect(policyName.length).toBeGreaterThan(50);
    expect(policyName.length).toBeLessThanOrEqual(100);
    await s.create({ policyName });
    const [first] = s.api.calls("POST", /^\/v1\/policies$/u);
    expect(first?.body).toMatchObject({
      name: policyName,
      rules: [{ name: policyName.slice(0, 50).trimEnd() }],
    });
    expect(
      (first?.body?.["rules"] as { name: string }[])[0]?.name.length,
    ).toBeLessThanOrEqual(50);

    const other = await quorumSetup();
    await other.create({ policyName, policyRuleName: "Acme canton" });
    expect(other.api.calls("POST", /^\/v1\/policies$/u)[0]?.body).toMatchObject(
      { name: policyName, rules: [{ name: "Acme canton" }] },
    );
  });

  it("gives two organizations with the same name, members and threshold two quorums and two policies (Privy deduplicates creates)", async () => {
    const s = await quorumSetup();
    // Two IDs sharing a long prefix (not UUIDs): the suffix is a hash, so they still differ.
    const first = await s.create({ organizationId: "organization-0001-a" });
    const second = await s.create({ organizationId: "organization-0001-b" });
    expect(first.displayName).not.toBe(second.displayName);
    expect(first.keyQuorum.keyQuorumId).not.toBe(second.keyQuorum.keyQuorumId);
    expect(first.policyId).not.toBe(second.policyId);
    expect(s.api.quorums.size).toBe(2);
    expect(s.api.policies.size).toBe(2);
    // The same organization again: Privy answers its own quorum, and the policy's idempotency key its own policy.
    await expect(
      s.create({ organizationId: "organization-0001-a" }),
    ).resolves.toEqual(first);
    expect(s.api.quorums.size).toBe(2);
    expect(s.api.policies.size).toBe(2);
    const keys = s.api
      .calls("POST", /^\/v1\/policies$/u)
      .map((request) => request.headers.get("privy-idempotency-key"));
    expect(keys).toEqual([
      deriveCantonPrivyStableId("privy_org_policy", [
        first.keyQuorum.keyQuorumId,
        "organization-0001-a",
        "Acme canton signatures",
      ]),
      deriveCantonPrivyStableId("privy_org_policy", [
        second.keyQuorum.keyQuorumId,
        "organization-0001-b",
        "Acme canton signatures",
      ]),
      keys[0],
    ]);
  });

  it("names the created quorum when its policy fails, and resumes with it without creating another", async () => {
    const s = await quorumSetup();
    s.api.state.override = (request) =>
      request.path === "/v1/policies"
        ? json(503, { error: `${APP_SECRET} ${BASIC}` })
        : undefined;
    const error = await s.create().catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(CantonPrivyError);
    expect(error).toMatchObject({
      code: "PRIVY_UNAVAILABLE",
      retryable: true,
      safeContext: { keyQuorumId: "kq-1", privyStatus: 503 },
    });
    expectNoSecrets(error, [APP_SECRET, btoa(`${APP_ID}:${APP_SECRET}`)]);
    delete s.api.state.override;

    await expect(s.create({ keyQuorumId: "kq-1" })).resolves.toEqual({
      keyQuorum: {
        keyQuorumId: "kq-1",
        threshold: 2,
        userIds: ["did:privy:alice", "did:privy:bob"],
        authorizationPublicKeysDer: [],
      },
      policyId: "policy-2",
      displayName: s.api.quorums.get("kq-1")?.display_name,
    });
    expect(s.api.calls("POST", /^\/v1\/key_quorums$/u)).toHaveLength(1);
    expect(s.api.calls("GET", /^\/v1\/key_quorums\/kq-1$/u)).toHaveLength(1);
    expect(s.api.policies.get("policy-2")).toMatchObject({ owner_id: "kq-1" });
  });

  it("resumes after Privy created the policy but answered 503, with no second policy", async () => {
    const s = await quorumSetup();
    s.api.state.replaceResponse = (request) =>
      request.path === "/v1/policies"
        ? json(503, { error: `${APP_SECRET} ${BASIC}` })
        : undefined;
    const error = await s.create().catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: "PRIVY_UNAVAILABLE",
      retryable: true,
      safeContext: { keyQuorumId: "kq-1", privyStatus: 503 },
    });
    expectNoSecrets(error, [APP_SECRET, btoa(`${APP_ID}:${APP_SECRET}`)]);
    // The policy exists at Privy although the answer failed.
    expect(s.api.policies.size).toBe(1);
    delete s.api.state.replaceResponse;

    const resumed = await s.create({ keyQuorumId: "kq-1" });
    expect(resumed.keyQuorum.keyQuorumId).toBe("kq-1");
    expect(s.api.policies.size).toBe(1);
    expect(resumed.policyId).toBe([...s.api.policies.keys()][0]);
    const policyRequests = s.api.calls("POST", /^\/v1\/policies$/u);
    expect(policyRequests).toHaveLength(2);
    const [firstKey, secondKey] = policyRequests.map((request) =>
      request.headers.get("privy-idempotency-key"),
    );
    expect(firstKey).toMatch(/^privy_org_policy_/u);
    expect(secondKey).toBe(firstKey);
    expect(s.api.calls("POST", /^\/v1\/key_quorums$/u)).toHaveLength(1);
  });

  it("resumes with the users named with or without did:privy:, but never with a different user", async () => {
    const s = await quorumSetup();
    await s.create();
    const policies = () => s.api.calls("POST", /^\/v1\/policies$/u).length;
    // Privy's quorum carries did:privy:; the app names the same users bare, in another order.
    await expect(
      s.create({ userIds: ["bob", "alice"], keyQuorumId: "kq-1" }),
    ).resolves.toMatchObject({
      keyQuorum: {
        keyQuorumId: "kq-1",
        threshold: 2,
        userIds: ["did:privy:alice", "did:privy:bob"],
      },
    });
    await expect(
      s.create({ userIds: ["did:privy:bob", "alice"], keyQuorumId: "kq-1" }),
    ).resolves.toMatchObject({ keyQuorum: { keyQuorumId: "kq-1" } });
    const before = policies();
    for (const alice of [
      "did:privy:did:privy:alice",
      "xdid:privy:alice",
      "DID:PRIVY:alice",
      "alicex",
    ]) {
      await expect(
        s.create({ userIds: [alice, "did:privy:bob"], keyQuorumId: "kq-1" }),
      ).rejects.toMatchObject({
        code: "WALLET_OWNERSHIP_MISMATCH",
        safeContext: { keyQuorumId: "kq-1" },
      });
    }
    expect(policies()).toBe(before);
  });

  it("refuses to resume with a quorum of other users or another threshold", async () => {
    const s = await quorumSetup();
    await s.create();
    const policies = s.api.calls("POST", /^\/v1\/policies$/u).length;
    for (const overrides of [
      { userIds: ["did:privy:alice", "did:privy:carol"] },
      { userIds: ["did:privy:alice"], threshold: 1 },
      { threshold: 1 },
    ]) {
      await expect(
        s.create({ ...overrides, keyQuorumId: "kq-1" }),
      ).rejects.toMatchObject({
        code: "WALLET_OWNERSHIP_MISMATCH",
        safeContext: { keyQuorumId: "kq-1" },
      });
    }
    await expect(s.create({ keyQuorumId: "kq-missing" })).rejects.toMatchObject(
      {
        code: "PRIVY_UNAVAILABLE",
        safeContext: { keyQuorumId: "kq-missing", privyStatus: 404 },
      },
    );
    expect(s.api.calls("POST", /^\/v1\/policies$/u)).toHaveLength(policies);
  });

  it("refuses to resume with a quorum that has keys, nests quorums or belongs to another organization, with no policy request", async () => {
    const s = await quorumSetup();
    const created = await s.create();
    const quorum = s.api.quorums.get(created.keyQuorum.keyQuorumId)!;
    const policies = () => s.api.calls("POST", /^\/v1\/policies$/u).length;
    const before = policies();
    const other = await generateP256KeyPair();
    const resume = (overrides = {}) =>
      s.create({ keyQuorumId: quorum.id, ...overrides });

    quorum.authorization_keys = [
      { public_key: other.publicKey, display_name: null },
    ];
    await expect(resume()).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
      message:
        "The key quorum does not have exactly these users and threshold, and no other members.",
      safeContext: { keyQuorumId: quorum.id },
    });
    quorum.authorization_keys = [];

    quorum.key_quorum_ids = ["kq-nested"];
    await expect(resume()).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
      message:
        "The key quorum does not have exactly these users and threshold, and no other members.",
      safeContext: { keyQuorumId: quorum.id },
    });
    delete quorum.key_quorum_ids;

    // Same name, users and threshold, but built for another organization.
    await expect(
      resume({ organizationId: "another-organization" }),
    ).rejects.toMatchObject({
      code: "WALLET_OWNERSHIP_MISMATCH",
      message: "The key quorum was not created for this organization.",
      safeContext: { keyQuorumId: quorum.id },
    });
    expect(policies()).toBe(before);
    // Its own organization still resumes.
    await expect(resume()).resolves.toEqual(created);
  });

  it("a quorum creation failure carries no quorum ID and no secret", async () => {
    const s = await quorumSetup();
    s.api.state.override = (request) =>
      request.path === "/v1/key_quorums"
        ? json(400, { error: `${APP_SECRET} ${BASIC}` })
        : undefined;
    const error = await s.create().catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: "PRIVY_UNAVAILABLE",
      retryable: false,
      safeContext: { privyStatus: 400 },
    });
    expect((error as CantonPrivyError).safeContext).not.toHaveProperty(
      "keyQuorumId",
    );
    expectNoSecrets(error, [APP_SECRET, btoa(`${APP_ID}:${APP_SECRET}`)]);
    expect(s.api.calls("POST", /^\/v1\/policies$/u)).toHaveLength(0);
  });
});

describe("privyNodeAuthorizationKey", () => {
  it("derives Privy's public key from the private key", async () => {
    const pair = await generateP256KeyPair();
    await expect(
      privyNodeAuthorizationKey({ keyRef: "k", privateKey: pair.privateKey }),
    ).resolves.toEqual({ keyRef: "k", publicKeyDer: pair.publicKey });
  });

  it("accepts the wallet-auth: prefix and line-wrapped input", async () => {
    const pair = await generateP256KeyPair();
    const wrapped = `wallet-auth:${pair.privateKey.replace(/(.{20})/gu, "$1\n")}\n`;
    await expect(
      privyNodeAuthorizationKey({ keyRef: " k ", privateKey: wrapped }),
    ).resolves.toEqual({ keyRef: "k", publicKeyDer: pair.publicKey });
  });

  it("refuses anything else without echoing it", async () => {
    const pair = await generateP256KeyPair();
    const ed25519 = (await crypto.subtle.generateKey(
      { name: "Ed25519" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const ed25519Pkcs8 = Buffer.from(
      await crypto.subtle.exportKey("pkcs8", ed25519.privateKey),
    ).toString("base64");
    for (const privateKey of [
      "not base64 at all: secret-material-0123456789",
      pair.publicKey, // an SPKI, not a PKCS#8 key
      ed25519Pkcs8,
      `${pair.privateKey.slice(0, 40)}secret-material-0123456789`,
      `wallet-api:${pair.privateKey}`, // only Privy's wallet-auth: prefix is read
      undefined as unknown as string,
    ]) {
      const error = await privyNodeAuthorizationKey({
        keyRef: "k",
        privateKey,
      }).catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect(error).toMatchObject({
        code: "AUTHORIZATION_KEY_UNAVAILABLE",
        phase: "authorization-key",
        safeContext: {},
      });
      expect((error as CantonPrivyError).cause).toBeUndefined();
      if (typeof privateKey === "string") {
        expectNoSecrets(error, [
          privateKey,
          pair.privateKey,
          "secret-material-0123456789",
        ]);
      }
    }
    await expect(
      privyNodeAuthorizationKey({ keyRef: " ", privateKey: pair.privateKey }),
    ).rejects.toMatchObject({ code: "AUTHORIZATION_KEY_UNAVAILABLE" });
  });
});

describe("createPrivyNodeServerWalletAdapter options", () => {
  it("refuses a missing client or authorizationContext", () => {
    const client = new PrivyClient({ appId: APP_ID, appSecret: APP_SECRET });
    for (const options of [
      undefined,
      {},
      { client: {}, authorizationContext: () => undefined },
      {
        client: { wallets: () => ({}) },
        authorizationContext: () => undefined,
      },
      {
        // No intents(): the organization methods could not be offered.
        client: { wallets: () => ({}), keyQuorums: () => ({}) },
        authorizationContext: () => undefined,
      },
      { client },
      { client, authorizationContext: "stage" },
    ]) {
      expect(() =>
        createPrivyNodeServerWalletAdapter(options as never),
      ).toThrowError(
        expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }),
      );
    }
  });

  it("types: a PrivyClient is a PrivyNodeClient, and the adapter is a CantonPrivyServerWalletAdapter", () => {
    const client: PrivyNodeClient = new PrivyClient({
      appId: APP_ID,
      appSecret: APP_SECRET,
    });
    const adapter: CantonPrivyServerWalletAdapter =
      createPrivyNodeServerWalletAdapter({
        client,
        authorizationContext: () => undefined,
      });
    expect(typeof adapter.rawSign).toBe("function");
    for (const method of [
      adapter.createKeyQuorumWallet,
      adapter.createRawSignIntent,
      adapter.getIntent,
      adapter.authorizeIntent,
      adapter.rejectIntent,
    ]) {
      expect(typeof method).toBe("function");
    }
    // The organization helper takes the same client.
    const organizationClient: Parameters<
      typeof createPrivyNodeOrganizationQuorum
    >[0]["client"] = client;
    expect(typeof organizationClient.policies).toBe("function");
  });
});
