/**
 * An organization's CNTN token wallet: node-sdk's real `createWallet` builds each action over the organization's managed
 * provider, the capture stops it before anything is signed, and the proposal is prepared (and later opened, approved
 * and executed) through the organization functions, with the policies of one declared action list. Privy is the fake
 * of `organization-support.ts`; the participant and DA's registry are answered in memory.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  WalletSubmitError,
  isWalletError,
  type Cip103Provider,
} from "@fairmint/canton-node-sdk/wallets";

/**
 * node-sdk's real `createWallet`, which a test can wrap to stand for a node-sdk that builds something other than the
 * action asked for: `provider` rewrites what each wallet sends, `wallet` wraps the wallet it returns.
 */
const nodeSdk = vi.hoisted(() => ({
  provider: undefined as
    ((provider: Cip103Provider) => Cip103Provider) | undefined,
  wallet: undefined as (<W extends object>(wallet: W) => W) | undefined,
}));
vi.mock("@fairmint/canton-node-sdk/wallets", async (importOriginal) => {
  const real =
    await importOriginal<typeof import("@fairmint/canton-node-sdk/wallets")>();
  return {
    ...real,
    createWallet: (options: Parameters<typeof real.createWallet>[0]) => {
      const wallet = real.createWallet(
        nodeSdk.provider
          ? { ...options, provider: nodeSdk.provider(options.provider) }
          : options,
      );
      return nodeSdk.wallet ? nodeSdk.wallet(wallet) : wallet;
    },
  };
});

import {
  CantonPrivyCip103Error,
  parseCantonPrivyTokenWalletCommand,
  type CantonPrivyCip103Command,
} from "../src/index.js";
import {
  approveCantonPrivyOrganizationTransaction,
  cantonPrivyOrganizationTokenActions,
  openCantonPrivyOrganizationIntent,
  prepareCantonPrivyOrganizationTransaction,
  proposeCantonPrivyOrganizationTransaction,
  resumeCantonPrivyOrganizationTransaction,
  type CantonPrivyCip103Read,
  type CantonPrivyOrganizationDraft,
} from "../src/server.js";
import {
  CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS,
  createNodeSdkCantonPrivyOrganizationTokenWallet,
  type CantonPrivyOrganizationProposal,
  type CantonPrivyOrganizationTokenWalletAction,
} from "../src/node-sdk.js";
import {
  bindingMatches,
  createCapturingProvider,
} from "../src/node-sdk/organization-wallet.js";
import { SYNCHRONIZER } from "./support.js";
import {
  ALICE,
  BOB,
  CAROL,
  HOUR,
  JWTS,
  NOW,
  setup,
  type OrganizationEnv,
} from "./organization-support.js";

const MINUTE = 60_000;
const DAY = 24 * HOUR;
const iso = (ms: number) => new Date(ms).toISOString();
const OPERATOR = `operator::1220${"2".repeat(64)}`;
const PROVIDER = `provider::1220${"3".repeat(64)}`;
const REGISTRAR = `registrar::1220${"1".repeat(64)}`;
const SENDER = `sender::1220${"5".repeat(64)}`;
const RECEIVER = `receiver::1220${"6".repeat(64)}`;
const CNTN = { admin: REGISTRAR, id: "CNTN" } as const;
const FACTORY_CID = "00fa";

const EVERY_ACTION = cantonPrivyOrganizationTokenActions({
  transfer: true,
  acceptTransferOffer: true,
  rejectTransferOffer: true,
  withdrawTransferOffer: true,
  acceptMintOffer: true,
  rejectMintOffer: true,
  requestBurn: true,
  cancelBurnRequest: true,
  createTransferPreapproval: true,
  removeTransferPreapproval: true,
});
const OFFERS_ONLY = cantonPrivyOrganizationTokenActions({
  acceptTransferOffer: true,
  rejectTransferOffer: true,
});

function active(
  contractId: string,
  qualifiedName: string,
  packageName: string,
  signatories: readonly string[],
  createArgument: Record<string, unknown>,
) {
  return {
    contractEntry: {
      JsActiveContract: {
        synchronizerId: SYNCHRONIZER,
        createdEvent: {
          contractId,
          templateId: `0123abcd:${qualifiedName}`,
          packageName,
          signatories: [...signatories],
          createArgument,
        },
      },
    },
  };
}

/** The organization party's contracts on the participant. */
function contractsOf(party: string, deadlines: { offer?: number } = {}) {
  const offerDeadline = deadlines.offer ?? NOW + 2 * HOUR;
  const registry = (
    contractId: string,
    name: string,
    args: Record<string, unknown>,
  ) =>
    active(contractId, name, "utility-registry-app-v0", [PROVIDER], {
      operator: OPERATOR,
      provider: PROVIDER,
      ...args,
    });
  const transfer = (sender: string, receiver: string) => ({
    sender,
    receiver,
    amount: "3.0",
    instrumentId: CNTN,
    requestedAt: iso(NOW - HOUR),
    executeBefore: iso(offerDeadline),
    meta: { values: {} },
    inputHoldingCids: [],
  });
  return {
    mintOffer: registry(
      "00d1",
      "Utility.Registry.App.V0.Model.Mint:MintOffer",
      {
        mint: {
          instrumentId: CNTN,
          amount: "5.0",
          holder: party,
          reference: "mint-1",
          requestedAt: iso(NOW - HOUR),
          executeBefore: iso(offerDeadline),
          meta: { values: {} },
        },
      },
    ),
    incoming: registry(
      "00e1",
      "Utility.Registry.App.V0.Model.Transfer:TransferOffer",
      { transfer: transfer(SENDER, party) },
    ),
    outgoing: registry(
      "00e2",
      "Utility.Registry.App.V0.Model.Transfer:TransferOffer",
      { transfer: transfer(party, RECEIVER) },
    ),
    burnRequest: registry(
      "00b1",
      "Utility.Registry.App.V0.Model.Burn:BurnRequest",
      {
        burn: {
          instrumentId: CNTN,
          amount: "2.0",
          holder: party,
          reference: "burn-1",
          requestedAt: iso(NOW - HOUR),
          executeBefore: iso(NOW + 3 * DAY),
          meta: { values: {} },
        },
        lockedHoldingCid: "00b0",
      },
    ),
    preapproval: active(
      "00c1",
      "Utility.Registry.App.V0.Model.TransferPreapproval:TransferPreapproval",
      "utility-registry-app-v0",
      [party],
      {
        operator: OPERATOR,
        receiver: party,
        instrumentAdmin: REGISTRAR,
        instrumentAllowances: [{ id: "CNTN" }],
      },
    ),
    holding: active(
      "00a1",
      "Utility.Registry.Holding.V0.Holding:Holding",
      "utility-registry-holding-v0",
      [REGISTRAR, party],
      {
        owner: party,
        instrument: { source: REGISTRAR, id: "CNTN" },
        amount: "100.0",
        lock: null,
      },
    ),
  };
}

type Entry = ReturnType<typeof active>;

/** The participant's reads: each ACS read gets the entries whose template its filter names. */
function serveReads(env: OrganizationEnv, entries: () => readonly Entry[]) {
  env.ledger.read.mockImplementation(async (input: CantonPrivyCip103Read) => {
    if (input.resource === "/v2/state/ledger-end") return { offset: 5 };
    const filter = JSON.stringify("body" in input ? input.body : {});
    return entries().filter((entry) => {
      const id = entry.contractEntry.JsActiveContract.createdEvent.templateId;
      return filter.includes(id.slice(id.indexOf(":")));
    });
  });
}

/** DA's Utilities API in memory: the operator, choice contexts and the transfer and burn factories. */
function registry() {
  const calls: string[] = [];
  const factory = {
    factoryId: FACTORY_CID,
    choiceContext: {
      choiceContextData: { values: {} },
      disclosedContracts: [
        {
          contractId: FACTORY_CID,
          templateId:
            "0123abcd:Utility.Registry.App.V0.Service.AllocationFactory:AllocationFactory",
          createdEventBlob: "CgA=",
        },
      ],
    },
  };
  return {
    calls,
    options: {
      fetch: async (url: string) => {
        calls.push(url);
        const answer = (body: unknown) => ({
          ok: true,
          status: 200,
          text: async () => JSON.stringify(body),
        });
        if (url.endsWith("/api/utilities/v0/operator")) {
          return answer({ partyId: OPERATOR });
        }
        if (url.includes("/choice-contexts/")) {
          return answer({
            choiceContextData: { values: {} },
            disclosedContracts: [],
          });
        }
        if (url.endsWith("/transfer-instruction/v1/transfer-factory")) {
          return answer({ ...factory, transferKind: "offer" });
        }
        if (url.endsWith("/api/utilities/v0/registry/burn/v0/request")) {
          return answer(factory);
        }
        return { ok: false, status: 404, text: async () => "not found" };
      },
      trustedProviders: { [REGISTRAR]: [PROVIDER] },
    },
  };
}

async function organization(
  options: {
    readonly offerDeadline?: number;
    readonly maxTtlMs?: number;
    readonly withoutPreapproval?: boolean;
  } = {},
) {
  let narrowed = false;
  const env = await setup({
    commandPolicy: (ledger) => {
      const every = EVERY_ACTION.commandPolicy({ ledger, now: () => NOW });
      const offers = OFFERS_ONLY.commandPolicy({ ledger, now: () => NOW });
      return (input) => (narrowed ? offers(input) : every(input));
    },
    policy: (partyId) =>
      EVERY_ACTION.walletPolicy({
        id: "org-policy",
        privyPolicyIds: ["policy-1"],
        partyHint: "acme",
        partyId,
      }),
  });
  const contracts = contractsOf(
    env.partyId,
    options.offerDeadline !== undefined ? { offer: options.offerDeadline } : {},
  );
  serveReads(env, () =>
    Object.entries(contracts)
      .filter(
        ([name]) => !(options.withoutPreapproval && name === "preapproval"),
      )
      .map(([, entry]) => entry),
  );
  const da = registry();
  const wallet = await createNodeSdkCantonPrivyOrganizationTokenWallet({
    ...env.base(ALICE),
    actions: EVERY_ACTION,
    network: "devnet",
    networkId: "canton:devnet",
    registry: da.options,
    ...(options.maxTtlMs !== undefined ? { maxTtlMs: options.maxTtlMs } : {}),
  });
  return {
    env,
    wallet,
    da,
    contracts,
    narrow: () => {
      narrowed = true;
    },
    widen: () => {
      narrowed = false;
    },
  };
}

/** Opens the draft, approves to the threshold and returns the executed status. */
async function approveToExecution(
  env: OrganizationEnv,
  proposal: CantonPrivyOrganizationProposal,
) {
  const opened = await openCantonPrivyOrganizationIntent({
    ...env.base(ALICE),
    draft: proposal.draft,
  });
  expect(opened.status).toBe("pending");
  await approveCantonPrivyOrganizationTransaction({
    ...env.base(ALICE),
    ticket: opened.ticket,
    approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
  });
  return approveCantonPrivyOrganizationTransaction({
    ...env.base(BOB),
    ticket: opened.ticket,
    approval: { userId: BOB, jwt: JWTS[BOB] as string },
  });
}

const lifetimeOf = (draft: CantonPrivyOrganizationDraft) =>
  Date.parse(draft.prepared.expiresAt) - Date.parse(draft.prepared.issuedAt);

beforeEach(() => {
  // node-sdk reads the system clock; the backend and the organization functions read the env's.
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
});
afterEach(() => {
  vi.useRealTimers();
  nodeSdk.provider = undefined;
  nodeSdk.wallet = undefined;
});

describe("createNodeSdkCantonPrivyOrganizationTokenWallet", () => {
  const cases: readonly [
    CantonPrivyOrganizationTokenWalletAction,
    (party: string) => Record<string, unknown>,
  ][] = [
    [
      { type: "acceptMintOffer", mintOfferCid: "00d1" },
      () => ({ contractId: "00d1", amount: "5.0", reference: "mint-1" }),
    ],
    [
      { type: "rejectMintOffer", mintOfferCid: "00d1" },
      () => ({ contractId: "00d1", amount: "5.0" }),
    ],
    [
      { type: "acceptTransferOffer", transferOfferCid: "00e1" },
      () => ({ contractId: "00e1", amount: "3.0", sender: SENDER }),
    ],
    [
      { type: "rejectTransferOffer", transferOfferCid: "00e1" },
      () => ({ contractId: "00e1", sender: SENDER }),
    ],
    [
      { type: "withdrawTransferOffer", transferOfferCid: "00e2" },
      () => ({ contractId: "00e2", receiver: RECEIVER }),
    ],
    [
      { type: "cancelBurnRequest", burnRequestCid: "00b1" },
      () => ({ contractId: "00b1", reference: "burn-1" }),
    ],
    [
      { type: "removeTransferPreapproval", preapprovalCid: "00c1" },
      () => ({ contractId: "00c1", instrumentAdmin: REGISTRAR }),
    ],
    [
      {
        type: "createTransferPreapproval",
        instrumentAdmin: REGISTRAR,
        instrumentIds: ["OTHER"],
      },
      () => ({ instrumentAdmin: REGISTRAR, instrumentIds: ["OTHER"] }),
    ],
    [
      {
        type: "transfer",
        receiver: RECEIVER,
        instrumentId: CNTN,
        amount: "1.5",
        memo: "invoice 7",
      },
      (party) => ({
        sender: party,
        receiver: RECEIVER,
        memo: "invoice 7",
        transferKind: "offer",
      }),
    ],
    [
      {
        type: "requestBurn",
        instrumentId: CNTN,
        amount: "4",
        reference: "org-burn-1",
      },
      () => ({ reference: "org-burn-1" }),
    ],
  ];

  for (const [action, expected] of cases) {
    it(`proposes ${action.type} without a template ID, and the ledger receives exactly that command`, async () => {
      const { env, wallet } = await organization();
      const proposal = await wallet.propose(action);
      // Prepared, with no Privy intent yet.
      expect(env.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();
      expect(env.privy.adapter.rawSign).not.toHaveBeenCalled();
      expect(proposal.command.action).toBe(action.type);
      expect(proposal.summary.title.length).toBeGreaterThan(0);
      expect(proposal.summary.lines.length).toBeGreaterThan(0);
      expect(proposal.summary).toMatchObject(expected(env.partyId));
      expect(proposal.locks.length).toBeGreaterThan(0);
      expect(env.ledger.prepareSubmission).toHaveBeenCalledTimes(1);
      const prepared = env.ledger.prepareSubmission.mock.calls[0]?.[0];
      expect(parseCantonPrivyTokenWalletCommand(prepared?.command)).toEqual(
        proposal.command,
      );
      expect(prepared?.commandId).toBe(proposal.draft.prepared.requestId);
      // The draft survives a JSON round trip (the app stores it).
      const stored = JSON.parse(
        JSON.stringify(proposal),
      ) as CantonPrivyOrganizationProposal;
      const executed = await approveToExecution(env, stored);
      expect(executed).toMatchObject({
        status: "executed",
        commandId: proposal.draft.prepared.requestId,
      });
      expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
      expect(
        env.ledger.executeSubmissionAndWait.mock.calls[0]?.[0],
      ).toMatchObject({ preparedTransaction: expect.any(String) });
    });
  }

  it("keeps the offer's deadline: a minute short of it, and refuses an offer too close to it", async () => {
    const soon = await organization({ offerDeadline: NOW + 2 * HOUR });
    const accept = await soon.wallet.propose({
      type: "acceptMintOffer",
      mintOfferCid: "00d1",
    });
    expect(lifetimeOf(accept.draft)).toBe(2 * HOUR - MINUTE);
    expect(accept.summary.executeBefore).toBe(iso(NOW + 2 * HOUR));
    // A reject does not depend on the deadline.
    const reject = await soon.wallet.propose({
      type: "rejectMintOffer",
      mintOfferCid: "00d1",
    });
    expect(lifetimeOf(reject.draft)).toBe(DAY);

    const tooSoon = await organization({ offerDeadline: NOW + 90_000 });
    await expect(
      tooSoon.wallet.propose({ type: "acceptMintOffer", mintOfferCid: "00d1" }),
    ).rejects.toMatchObject({ code: "SIGNING_REQUEST_EXPIRED" });
    await expect(
      tooSoon.wallet.propose({
        type: "acceptTransferOffer",
        transferOfferCid: "00e1",
      }),
    ).rejects.toMatchObject({ code: "SIGNING_REQUEST_EXPIRED" });
    expect(tooSoon.env.ledger.prepareSubmission).not.toHaveBeenCalled();

    const expired = await organization({ offerDeadline: NOW - MINUTE });
    await expect(
      expired.wallet.propose({
        type: "acceptTransferOffer",
        transferOfferCid: "00e1",
      }),
    ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
    expect(expired.env.ledger.prepareSubmission).not.toHaveBeenCalled();
    expect(
      expired.env.privy.adapter.createRawSignIntent,
    ).not.toHaveBeenCalled();
  });

  it("gives a transfer and a burn a deadline past the approval window, and refuses one that leaves too little", async () => {
    const { env, wallet } = await organization({ maxTtlMs: 4 * HOUR });
    const transfer = await wallet.propose({
      type: "transfer",
      receiver: RECEIVER,
      instrumentId: CNTN,
      amount: "1",
    });
    expect(lifetimeOf(transfer.draft)).toBe(4 * HOUR);
    // node-sdk's 24 hours, counted from the end of the approval window.
    expect(transfer.summary.executeBefore).toBe(iso(NOW + 4 * HOUR + DAY));
    const burn = await wallet.propose({
      type: "requestBurn",
      instrumentId: CNTN,
      amount: "1",
    });
    expect(lifetimeOf(burn.draft)).toBe(4 * HOUR);
    expect(burn.summary.executeBefore).toBe(iso(NOW + 4 * HOUR + 7 * DAY));
    expect(burn.summary.reference).toMatch(/^holder-burn-/u);

    // A given deadline shortens the window so an hour of settlement stays.
    const short = await wallet.propose({
      type: "transfer",
      receiver: RECEIVER,
      instrumentId: CNTN,
      amount: "1",
      executeBefore: new Date(NOW + 3 * HOUR),
    });
    expect(lifetimeOf(short.draft)).toBe(
      3 * HOUR - CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS,
    );
    expect(short.summary.executeBefore).toBe(iso(NOW + 3 * HOUR));

    const prepares = env.ledger.prepareSubmission.mock.calls.length;
    for (const action of [
      {
        type: "transfer",
        receiver: RECEIVER,
        instrumentId: CNTN,
        amount: "1",
        executeBefore: new Date(NOW + HOUR + 30_000),
      },
      {
        type: "requestBurn",
        instrumentId: CNTN,
        amount: "1",
        executeBefore: new Date(NOW + HOUR),
      },
    ] as const) {
      await expect(wallet.propose(action)).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
      });
    }
    expect(env.ledger.prepareSubmission).toHaveBeenCalledTimes(prepares);
  });

  it("ends a transfer's approval window before Splice 0.10.x's 24-hour requestedAt limit", async () => {
    const { env, wallet } = await organization();
    const transfer = await wallet.propose({
      type: "transfer",
      receiver: RECEIVER,
      instrumentId: CNTN,
      amount: "1",
    });
    // node-sdk stamps requestedAt at now - 60 s; the window ends 5 minutes before it turns 24 hours old.
    expect(transfer.command).toMatchObject({ requestedAt: iso(NOW - MINUTE) });
    expect(transfer.draft.prepared.expiresAt).toBe(
      iso(NOW - MINUTE + DAY - 5 * MINUTE),
    );
    expect(env.ledger.prepareSubmission).toHaveBeenCalledTimes(1);
    // The default deadline counts node-sdk's 24 hours from the end of that window (asked before requestedAt exists).
    expect(transfer.summary.executeBefore).toBe(
      iso(NOW + DAY - 5 * MINUTE + DAY),
    );
    // A burn request is not a Splice transfer: its window is the full maxTtlMs.
    const burn = await wallet.propose({
      type: "requestBurn",
      instrumentId: CNTN,
      amount: "1",
    });
    expect(lifetimeOf(burn.draft)).toBe(DAY);

    // A node-sdk whose clock is a day behind stamps a requestedAt too old to approve: refused before preparing.
    vi.setSystemTime(NOW - DAY + 5 * MINUTE);
    await expect(
      wallet.propose({
        type: "transfer",
        receiver: RECEIVER,
        instrumentId: CNTN,
        amount: "1",
        executeBefore: new Date(NOW + 2 * HOUR),
      }),
    ).rejects.toMatchObject({
      code: "SIGNING_REQUEST_EXPIRED",
      message: expect.stringContaining("requestedAt is too old") as unknown,
    });
    expect(env.ledger.prepareSubmission).toHaveBeenCalledTimes(2);
  });

  it("locks what each proposal consumes, so accepting and rejecting one offer collide", async () => {
    const { wallet } = await organization();
    const accept = await wallet.propose({
      type: "acceptTransferOffer",
      transferOfferCid: "00e1",
    });
    const reject = await wallet.propose({
      type: "rejectTransferOffer",
      transferOfferCid: "00e1",
    });
    expect(accept.locks).toEqual(["contract:00e1"]);
    expect(reject.locks).toEqual(accept.locks);
    const transfer = await wallet.propose({
      type: "transfer",
      receiver: RECEIVER,
      instrumentId: CNTN,
      amount: "1",
    });
    const burn = await wallet.propose({
      type: "requestBurn",
      instrumentId: CNTN,
      amount: "1",
    });
    expect(transfer.locks).toEqual(["holding:00a1"]);
    expect(burn.locks).toEqual(transfer.locks);
    const preapproval = await wallet.propose({
      type: "createTransferPreapproval",
      instrumentAdmin: REGISTRAR,
      instrumentIds: ["OTHER"],
    });
    expect(preapproval.locks).toEqual([`preapproval:${REGISTRAR}`]);
  });

  it("refuses an undeclared or malformed action before anything is read or prepared", async () => {
    const env = await setup();
    const wallet = await createNodeSdkCantonPrivyOrganizationTokenWallet({
      ...env.base(ALICE),
      actions: OFFERS_ONLY,
      network: "devnet",
      networkId: "canton:devnet",
      registry: registry().options,
    });
    expect(wallet.actions).toEqual([
      "acceptTransferOffer",
      "rejectTransferOffer",
    ]);
    const reads = env.ledger.read.mock.calls.length;
    for (const action of [
      { type: "acceptMintOffer", mintOfferCid: "00d1" },
      { type: "releaseExpiredLock", lockedHoldingCid: "00c1" },
      { type: "acceptTransferOffer" },
      { type: "acceptTransferOffer", transferOfferCid: " 00e1" },
      { type: "acceptTransferOffer", transferOfferCid: "00e1", extra: 1 },
      { type: "acceptTransferOffer", mintOfferCid: "00e1" },
      null,
      "acceptTransferOffer",
    ]) {
      await expect(
        wallet.propose(
          action as unknown as CantonPrivyOrganizationTokenWalletAction<"acceptTransferOffer">,
        ),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    const undeclared = () => {
      // @ts-expect-error acceptMintOffer is not declared.
      return wallet.propose({ type: "acceptMintOffer", mintOfferCid: "00d1" });
    };
    await expect(undeclared()).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    // A declared action type-checks.
    const declaredAction: Parameters<typeof wallet.propose>[0] = {
      type: "rejectTransferOffer",
      transferOfferCid: "00e9",
    };
    expect(declaredAction.type).toBe("rejectTransferOffer");
    expect(env.ledger.read).toHaveBeenCalledTimes(reads);
    expect(env.ledger.prepareSubmission).not.toHaveBeenCalled();
    expect(env.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();

    const { wallet: every, env: other } = await organization();
    for (const action of [
      { type: "transfer", receiver: RECEIVER, instrumentId: CNTN, amount: "0" },
      {
        type: "transfer",
        receiver: RECEIVER,
        instrumentId: CNTN,
        amount: "1e3",
      },
      {
        type: "transfer",
        receiver: RECEIVER,
        instrumentId: { admin: REGISTRAR },
        amount: "1",
      },
      {
        type: "requestBurn",
        instrumentId: CNTN,
        amount: "1",
        executeBefore: "2026-12-01T00:00:00Z",
      },
      {
        type: "createTransferPreapproval",
        instrumentAdmin: REGISTRAR,
        instrumentIds: ["A", "A"],
      },
    ]) {
      await expect(
        every.propose(
          action as unknown as CantonPrivyOrganizationTokenWalletAction,
        ),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
    expect(other.ledger.prepareSubmission).not.toHaveBeenCalled();
  });

  it("refuses a contract that is not in the party's state, and passes node-sdk's own refusals through", async () => {
    const { env, wallet } = await organization();
    for (const action of [
      { type: "acceptMintOffer", mintOfferCid: "00ff" },
      { type: "acceptTransferOffer", transferOfferCid: "00e2" },
      { type: "withdrawTransferOffer", transferOfferCid: "00e1" },
      { type: "cancelBurnRequest", burnRequestCid: "00ff" },
      { type: "removeTransferPreapproval", preapprovalCid: "00ff" },
    ] as const) {
      await expect(wallet.propose(action)).rejects.toMatchObject({
        code: "STATE_CONFLICT",
      });
    }
    // node-sdk refuses a preapproval that one of the party's preapprovals already covers.
    const covered = await wallet
      .propose({
        type: "createTransferPreapproval",
        instrumentAdmin: REGISTRAR,
        instrumentIds: ["CNTN"],
      })
      .catch((error: unknown) => error);
    expect(isWalletError(covered)).toBe(true);
    expect(covered).toMatchObject({ code: "already-exists" });
    // node-sdk refuses a transfer the holdings cannot cover.
    const tooMuch = await wallet
      .propose({
        type: "transfer",
        receiver: RECEIVER,
        instrumentId: CNTN,
        amount: "1000",
      })
      .catch((error: unknown) => error);
    expect(isWalletError(tooMuch)).toBe(true);
    expect(env.ledger.prepareSubmission).not.toHaveBeenCalled();
    expect(env.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();
  });

  it("checks the wallet against Privy when it is created", async () => {
    const env = await setup();
    env.privy.setQuorum({ ...env.quorum, threshold: 1 });
    await expect(
      createNodeSdkCantonPrivyOrganizationTokenWallet({
        ...env.base(ALICE),
        actions: EVERY_ACTION,
        network: "devnet",
        networkId: "canton:devnet",
      }),
    ).rejects.toMatchObject({ code: "WALLET_OWNERSHIP_MISMATCH" });
    for (const bad of [
      { maxTtlMs: 30_000 },
      { maxTtlMs: 25 * HOUR },
      { network: "testnet" },
      { actions: { actions: [] } },
      { wallet: { ...env.wallet, keyQuorum: undefined } },
    ]) {
      await expect(
        createNodeSdkCantonPrivyOrganizationTokenWallet({
          ...env.base(ALICE),
          actions: EVERY_ACTION,
          network: "devnet",
          networkId: "canton:devnet",
          ...(bad as object),
        }),
      ).rejects.toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
    }
  });

  it("reads the party's state through the managed provider", async () => {
    const { wallet, env } = await organization();
    const state = await wallet.loadState();
    expect(state.mintOffers.map((offer) => offer.contractId)).toEqual(["00d1"]);
    expect(
      state.transferOffers.incoming.map((offer) => offer.contractId),
    ).toEqual(["00e1"]);
    expect(wallet.partyId).toBe(env.partyId);
  });

  it("the policies run on the proposal: the wallet's and the backend's, both from the one list", async () => {
    // The backend's list is narrower than the wallet's: the backend refuses at prepare.
    const env = await setup({
      commandPolicy: (ledger) =>
        OFFERS_ONLY.commandPolicy({ ledger, now: () => NOW }),
    });
    serveReads(env, () => Object.values(contractsOf(env.partyId)));
    const wallet = await createNodeSdkCantonPrivyOrganizationTokenWallet({
      ...env.base(ALICE),
      actions: EVERY_ACTION,
      network: "devnet",
      networkId: "canton:devnet",
      registry: registry().options,
    });
    const refused = await wallet
      .propose({ type: "acceptMintOffer", mintOfferCid: "00d1" })
      .catch((error: unknown) => error);
    expect(refused).toBeInstanceOf(CantonPrivyCip103Error);
    expect(refused).toMatchObject({
      code: -32000,
      data: { category: "not-allowed", submitted: false },
    });
    expect(env.ledger.prepareSubmission).not.toHaveBeenCalled();

    // The wallet's list is narrower than the backend's: the wallet's policy refuses after prepare.
    const walletOnly = await setup({
      commandPolicy: (ledger) =>
        EVERY_ACTION.commandPolicy({ ledger, now: () => NOW }),
      policy: (partyId) =>
        OFFERS_ONLY.walletPolicy({
          id: "org-policy",
          privyPolicyIds: ["policy-1"],
          partyHint: "acme",
          partyId,
        }),
    });
    serveReads(walletOnly, () =>
      Object.values(contractsOf(walletOnly.partyId)),
    );
    const narrow = await createNodeSdkCantonPrivyOrganizationTokenWallet({
      ...walletOnly.base(ALICE),
      actions: EVERY_ACTION,
      network: "devnet",
      networkId: "canton:devnet",
      registry: registry().options,
    });
    await expect(
      narrow.propose({ type: "acceptMintOffer", mintOfferCid: "00d1" }),
    ).rejects.toMatchObject({ code: "MANAGED_POLICY_DENIED" });
    expect(walletOnly.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();
  });
});

describe("what node-sdk built, checked before anything is prepared", () => {
  /** node-sdk sends `edit`'s submission instead of its own. */
  function rewriteSubmission(
    edit: (params: Record<string, unknown>) => Record<string, unknown>,
  ) {
    nodeSdk.provider = (provider) => ({
      ...provider,
      request: (args) =>
        provider.request(
          args.method === "prepareExecuteAndWait"
            ? ({
                ...args,
                params: edit(args.params as unknown as Record<string, unknown>),
              } as unknown as typeof args)
            : args,
        ),
    });
  }
  /** Replaces text in the submitted command (JSON), leaving the rest of the submission as node-sdk built it. */
  const inCommands =
    (from: string, to: string) => (params: Record<string, unknown>) => ({
      ...params,
      commands: JSON.parse(
        JSON.stringify(params["commands"]).split(from).join(to),
      ) as unknown,
    });
  /** node-sdk's wallet, with `method` wrapped. */
  function wrapMethod(
    method: string,
    wrap: (
      real: (...args: unknown[]) => Promise<unknown>,
    ) => (...args: unknown[]) => Promise<unknown>,
  ) {
    nodeSdk.wallet = <W extends object>(wallet: W): W =>
      new Proxy(wallet, {
        get(target, property, receiver) {
          const value = Reflect.get(target, property, receiver) as unknown;
          if (typeof value !== "function") return value;
          const bound = (
            value as (...args: unknown[]) => Promise<unknown>
          ).bind(target);
          return property === method ? wrap(bound) : bound;
        },
      });
  }
  function expectNothingPrepared(env: OrganizationEnv) {
    expect(env.ledger.prepareSubmission).not.toHaveBeenCalled();
    expect(env.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();
    expect(env.privy.adapter.rawSign).not.toHaveBeenCalled();
  }

  for (const [label, action, from, to] of [
    [
      "accept X but the command is for Y",
      { type: "acceptMintOffer", mintOfferCid: "00d1" },
      '"00d1"',
      '"00e1"',
    ],
    [
      "a transfer for another amount",
      {
        type: "transfer",
        receiver: RECEIVER,
        instrumentId: CNTN,
        amount: "1.5",
      },
      '"1.5000000000"',
      '"2.5000000000"',
    ],
    [
      "a transfer to another receiver",
      {
        type: "transfer",
        receiver: RECEIVER,
        instrumentId: CNTN,
        amount: "1.5",
      },
      RECEIVER,
      SENDER,
    ],
    [
      "a transfer with another deadline",
      {
        type: "transfer",
        receiver: RECEIVER,
        instrumentId: CNTN,
        amount: "1.5",
      },
      // The default: the approval window (24 hours less Splice's 5-minute margin) plus node-sdk's 24 hours.
      '"executeBefore":"2026-11-26T11:55:00.000Z"',
      '"executeBefore":"2026-11-27T11:55:00.000Z"',
    ],
    [
      "a preapproval for other instruments",
      {
        type: "createTransferPreapproval",
        instrumentAdmin: REGISTRAR,
        instrumentIds: ["OTHER"],
      },
      '"OTHER"',
      '"ELSE"',
    ],
  ] as const) {
    it(`refuses a command that is not the action asked for (${label})`, async () => {
      const { env, wallet } = await organization();
      rewriteSubmission(inCommands(from, to));
      await expect(wallet.propose(action)).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message: expect.stringContaining("not the action asked for") as unknown,
      });
      expectNothingPrepared(env);
    });
  }

  it("passes node-sdk's own error through when it fails after the capture with anything but its submit error", async () => {
    const { env, wallet } = await organization();
    const later = new Error("a later node-sdk step failed");
    wrapMethod("acceptMintOffer", (real) => async (...args) => {
      await real(...args).catch(() => undefined);
      throw later;
    });
    await expect(
      wallet.propose({ type: "acceptMintOffer", mintOfferCid: "00d1" }),
    ).rejects.toBe(later);
    expectNothingPrepared(env);
  });

  it("passes a submit error for another command through", async () => {
    const { env, wallet } = await organization();
    const elsewhere = new WalletSubmitError("failed", "another submission", {
      commandId: "another-command",
    });
    wrapMethod("acceptMintOffer", (real) => async (...args) => {
      await real(...args).catch(() => undefined);
      throw elsewhere;
    });
    await expect(
      wallet.propose({ type: "acceptMintOffer", mintOfferCid: "00d1" }),
    ).rejects.toBe(elsewhere);
    expectNothingPrepared(env);
  });

  it("refuses a submission the capture refused (a synchronizer node-sdk named) with the reason, not node-sdk's error", async () => {
    const { env, wallet } = await organization();
    rewriteSubmission((params) => ({
      ...params,
      synchronizerId: SYNCHRONIZER,
    }));
    const error = await wallet
      .propose({ type: "acceptMintOffer", mintOfferCid: "00d1" })
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      message: expect.stringContaining(
        "unexpected submission fields",
      ) as unknown,
    });
    expect(isWalletError(error)).toBe(false);
    expectNothingPrepared(env);
  });
});

describe("the execute re-check", () => {
  it("fails a pending proposal once its action leaves the list, and executes it once it is back", async () => {
    const { env, wallet, narrow, widen } = await organization();
    const proposal = await wallet.propose({
      type: "acceptMintOffer",
      mintOfferCid: "00d1",
    });
    const opened = await openCantonPrivyOrganizationIntent({
      ...env.base(ALICE),
      draft: proposal.draft,
    });
    await approveCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ticket: opened.ticket,
      approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
    });
    narrow();
    const refused = await approveCantonPrivyOrganizationTransaction({
      ...env.base(BOB),
      ticket: opened.ticket,
      approval: { userId: BOB, jwt: JWTS[BOB] as string },
    }).catch((error: unknown) => error);
    expect(refused).toBeInstanceOf(CantonPrivyCip103Error);
    expect(refused).toMatchObject({
      code: 4100,
      data: { category: "not-allowed", submitted: false },
    });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
    // Refused before the claim: the operation is still executable once the action is allowed again.
    widen();
    await expect(
      resumeCantonPrivyOrganizationTransaction({
        ...env.base("job"),
        ticket: opened.ticket,
      }),
    ).resolves.toMatchObject({ status: "executed" });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("asks the backend's authorize hook again at execute", async () => {
    let allowed = true;
    const authorize = vi.fn(() => allowed);
    const env = await setup({ authorize });
    const status = await proposeCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      command: mintOfferAccept(),
      ttlMs: HOUR,
    });
    expect(authorize).toHaveBeenCalledTimes(1);
    allowed = false;
    await approveCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ticket: status.ticket,
      approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
    });
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(CAROL),
        ticket: status.ticket,
        approval: { userId: CAROL, jwt: JWTS[CAROL] as string },
      }),
    ).rejects.toMatchObject({ code: 4100, data: { submitted: false } });
    expect(authorize).toHaveBeenLastCalledWith(
      expect.objectContaining({
        auth: { userId: CAROL },
        command: mintOfferAccept(),
        disclosedContracts: [],
        action: expect.objectContaining({ action: "acceptMintOffer" }),
      }),
    );
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("answers a policy that throws at execute with submitted: false", async () => {
    let fail = false;
    const env = await setup({
      authorizeCommand: () => {
        if (fail) throw new Error("policy store down");
        return true;
      },
    });
    const status = await proposeCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      command: mintOfferAccept(),
      ttlMs: HOUR,
    });
    fail = true;
    await approveCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      ticket: status.ticket,
      approval: { userId: ALICE, jwt: JWTS[ALICE] as string },
    });
    await expect(
      approveCantonPrivyOrganizationTransaction({
        ...env.base(BOB),
        ticket: status.ticket,
        approval: { userId: BOB, jwt: JWTS[BOB] as string },
      }),
    ).rejects.toMatchObject({ code: -32603, data: { submitted: false } });
    expect(env.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });
});

function mintOfferAccept(contractId = "00d1"): CantonPrivyCip103Command {
  return {
    ExerciseCommand: {
      templateId:
        "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
      contractId,
      choice: "MintOffer_Accept",
      choiceArgument: {
        extraArgs: { context: { values: {} }, meta: { values: {} } },
      },
    },
  };
}

describe("prepare, then open", () => {
  it("prepares with no Privy write, and opens the intent from the stored draft on any instance", async () => {
    const env = await setup();
    const draft = await prepareCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      command: mintOfferAccept(),
      commandId: "org-draft-1",
      ttlMs: HOUR,
    });
    expect(draft).toMatchObject({ version: 1, walletId: "org-wallet" });
    expect(env.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();
    expect(env.privy.adapter.rawSign).not.toHaveBeenCalled();
    expect(env.policy.authorize).toHaveBeenCalledTimes(1);
    const stored = JSON.parse(
      JSON.stringify(draft),
    ) as CantonPrivyOrganizationDraft;
    // Another instance (same secret) opens it, as a job would.
    const other = await env.makeBackend();
    const opened = await openCantonPrivyOrganizationIntent({
      ...env.base("job", other),
      draft: stored,
    });
    expect(opened).toMatchObject({
      status: "pending",
      ticket: { walletId: "org-wallet", intentId: "intent-1" },
    });
    expect(opened.ticket.prepared).toEqual(draft.prepared);
    expect(env.privy.adapter.createRawSignIntent).toHaveBeenCalledWith(
      expect.objectContaining({
        walletId: "org-wallet",
        payloadHex: draft.prepared.payloadHex,
        expiresAt: draft.prepared.expiresAt,
      }),
    );
    // Opening asks no one: the proposal was authorized at prepare.
    expect(env.authorizeActor).toHaveBeenCalledTimes(1);
  });

  it("refuses a tampered, foreign or expired draft before Privy is asked", async () => {
    const env = await setup();
    const draft = await prepareCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      command: mintOfferAccept(),
      ttlMs: HOUR,
    });
    const another = await prepareCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      command: mintOfferAccept("00d2"),
      ttlMs: HOUR,
    });
    const open = (value: unknown) =>
      openCantonPrivyOrganizationIntent({
        ...env.base(ALICE),
        draft: value as CantonPrivyOrganizationDraft,
      });
    // Another draft's payload under this draft's binding token.
    await expect(
      open({
        ...draft,
        prepared: {
          ...another.prepared,
          bindingToken: draft.prepared.bindingToken,
          operationId: draft.prepared.operationId,
          requestId: draft.prepared.requestId,
        },
      }),
    ).rejects.toMatchObject({ code: "SIGNER_PARTY_MISMATCH" });
    await expect(
      open({ ...draft, walletId: "other-wallet" }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    await expect(
      open({ ...draft, intentId: "intent-9" }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    await expect(open({ ...draft, version: 2 })).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    expect(env.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();
    env.advance(HOUR);
    await expect(open(draft)).rejects.toMatchObject({
      code: "SIGNING_REQUEST_EXPIRED",
    });
    expect(env.privy.adapter.createRawSignIntent).not.toHaveBeenCalled();
  });

  it("propose is prepare then open", async () => {
    const env = await setup();
    const status = await proposeCantonPrivyOrganizationTransaction({
      ...env.base(ALICE),
      command: mintOfferAccept(),
      ttlMs: HOUR,
    });
    expect(status.status).toBe("pending");
    expect(env.privy.adapter.createRawSignIntent).toHaveBeenCalledTimes(1);
  });
});

describe("the capture", () => {
  const party = `acme::1220${"4".repeat(64)}`;
  const reader = { request: vi.fn(async () => ({ offset: 1 })) };
  const submission = (overrides: Record<string, unknown> = {}) => ({
    method: "prepareExecuteAndWait" as const,
    params: {
      commandId: "cmd-1",
      commands: [mintOfferAccept()],
      actAs: [party],
      ...overrides,
    } as never,
  });

  it("keeps exactly one submission and answers it not submitted", async () => {
    const capture = createCapturingProvider(reader, party);
    await expect(capture.provider.request(submission())).rejects.toMatchObject({
      code: -32000,
    });
    expect(capture.captured()).toEqual({
      commandId: "cmd-1",
      command: mintOfferAccept(),
      disclosedContracts: [],
    });
    expect(capture.refused()).toBeNull();
    // A second one is refused, and the first stays.
    await expect(capture.provider.request(submission())).rejects.toMatchObject({
      code: -32000,
    });
    expect(capture.refused()).toBe("a second submission");
    expect(capture.captured()?.commandId).toBe("cmd-1");
  });

  it("refuses a submission that is not exactly one command acting as the party, and every other method", async () => {
    for (const [overrides, reason] of [
      [
        { commands: [mintOfferAccept(), mintOfferAccept("00d2")] },
        "not exactly one command",
      ],
      [{ commands: [] }, "not exactly one command"],
      [{ actAs: [party, party] }, "acting as another party"],
      [
        { actAs: [`mallory::1220${"9".repeat(64)}`] },
        "acting as another party",
      ],
      [{ synchronizerId: SYNCHRONIZER }, "unexpected submission fields"],
      [
        { packageIdSelectionPreference: ["pkg-1"] },
        "unexpected submission fields",
      ],
      [{ commandId: "" }, "an invalid command ID"],
      [
        { disclosedContracts: [{ contractId: "00aa" }] },
        "invalid disclosed contracts",
      ],
      [{ commands: ["not a command"] }, "an invalid command"],
    ] as const) {
      const capture = createCapturingProvider(reader, party);
      await expect(
        capture.provider.request(submission(overrides)),
      ).rejects.toMatchObject({ code: -32000 });
      expect(capture.captured()).toBeNull();
      expect(capture.refused()).toBe(reason);
    }
    const capture = createCapturingProvider(reader, party);
    for (const method of [
      "signMessage",
      "connect",
      "getPrimaryAccount",
    ] as const) {
      await expect(
        capture.provider.request({ method, params: { message: "x" } } as never),
      ).rejects.toMatchObject({ code: 4200 });
    }
    await expect(
      capture.provider.request({
        method: "ledgerApi",
        params: { requestMethod: "get", resource: "/v2/state/ledger-end" },
      }),
    ).resolves.toEqual({ offset: 1 });
  });

  it("binds the command to the action asked for", () => {
    const transfer = {
      action: "transfer",
      factoryId: FACTORY_CID,
      expectedAdmin: REGISTRAR,
      sender: party,
      receiver: RECEIVER,
      amount: "1.5000000000",
      instrumentId: CNTN,
      requestedAt: iso(NOW - MINUTE),
      executeBefore: iso(NOW + DAY),
      inputHoldingCids: ["00a1"],
      choiceContext: {},
      meta: {},
    } as const;
    const asked = {
      type: "transfer",
      receiver: RECEIVER,
      instrumentId: CNTN,
      amount: "1.5",
      requirePreapproval: false,
    } as const;
    const deadline = new Date(NOW + DAY);
    expect(bindingMatches(transfer, asked, party, deadline)).toBe(true);
    expect(
      bindingMatches({ ...transfer, amount: "1.6" }, asked, party, deadline),
    ).toBe(false);
    expect(
      bindingMatches({ ...transfer, receiver: SENDER }, asked, party, deadline),
    ).toBe(false);
    expect(
      bindingMatches({ ...transfer, sender: SENDER }, asked, party, deadline),
    ).toBe(false);
    expect(
      bindingMatches(transfer, asked, party, new Date(NOW + 2 * DAY)),
    ).toBe(false);
    expect(
      bindingMatches({ ...transfer, memo: "x" }, asked, party, deadline),
    ).toBe(false);
    const accept = {
      action: "acceptMintOffer",
      contractId: "00d1",
      choiceContext: {},
    } as const;
    expect(
      bindingMatches(
        accept,
        { type: "acceptMintOffer", mintOfferCid: "00d1" },
        party,
        undefined,
      ),
    ).toBe(true);
    expect(
      bindingMatches(
        accept,
        { type: "acceptMintOffer", mintOfferCid: "00d2" },
        party,
        undefined,
      ),
    ).toBe(false);
    expect(
      bindingMatches(
        accept,
        { type: "rejectMintOffer", mintOfferCid: "00d1" },
        party,
        undefined,
      ),
    ).toBe(false);
    const preapproval = {
      action: "createTransferPreapproval",
      operator: OPERATOR,
      receiver: party,
      instrumentAdmin: REGISTRAR,
      instrumentIds: ["CNTN"],
    } as const;
    const askedPreapproval = {
      type: "createTransferPreapproval",
      instrumentAdmin: REGISTRAR,
      instrumentIds: ["CNTN"],
    } as const;
    expect(
      bindingMatches(preapproval, askedPreapproval, party, undefined),
    ).toBe(true);
    expect(
      bindingMatches(
        { ...preapproval, receiver: SENDER },
        askedPreapproval,
        party,
        undefined,
      ),
    ).toBe(false);
    expect(
      bindingMatches(
        { ...preapproval, instrumentIds: [] },
        askedPreapproval,
        party,
        undefined,
      ),
    ).toBe(false);
  });
});
