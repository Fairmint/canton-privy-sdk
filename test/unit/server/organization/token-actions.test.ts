/**
 * The organization token actions' deadline clamps and command binding (`bindingMatches`), run through node-sdk's
 * real `createWallet` and the capture as in the organization-wallet suite. Privy is the fake of
 * `privy-organization.ts`; the participant and DA's registry are answered in memory.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { type Cip103Provider } from "@fairmint/canton-node-sdk/wallets";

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
  cantonPrivyOrganizationTokenActions,
  type CantonLedgerRead,
  type CantonPrivyOrganizationDraft,
} from "../../../../src/server.js";
import { createNodeSdkCantonPrivyOrganizationTokenWallet } from "../../../../src/node-sdk.js";
import { bindingMatches } from "../../../../src/node-sdk/organization-wallet.js";
import { SYNCHRONIZER } from "../../../support/index.js";
import {
  ALICE,
  HOUR,
  NOW,
  setup,
  type OrganizationEnv,
} from "../../../support/privy-organization.js";
import { CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS } from "../../../../src/node-sdk/organization-wallet.js";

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
  "transfer.accept": true,
  "transfer.reject": true,
  "transfer.withdraw": true,
  "mintOffer.accept": true,
  "mintOffer.reject": true,
  "burn.request": true,
  "burn.cancel": true,
  "preapproval.create": true,
  "preapproval.remove": true,
});
const OFFERS_ONLY = cantonPrivyOrganizationTokenActions({
  "transfer.accept": true,
  "transfer.reject": true,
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
  env.ledger.read.mockImplementation(async (input: CantonLedgerRead) => {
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
  it("keeps the offer's deadline: a minute short of it, and refuses an offer too close to it", async () => {
    const soon = await organization({ offerDeadline: NOW + 2 * HOUR });
    const accept = await soon.wallet.propose({
      type: "mintOffer.accept",
      mintOfferCid: "00d1",
    });
    expect(lifetimeOf(accept.draft)).toBe(2 * HOUR - MINUTE);
    expect(accept.summary.executeBefore).toBe(iso(NOW + 2 * HOUR));
    // A reject does not depend on the deadline.
    const reject = await soon.wallet.propose({
      type: "mintOffer.reject",
      mintOfferCid: "00d1",
    });
    expect(lifetimeOf(reject.draft)).toBe(DAY);

    const tooSoon = await organization({ offerDeadline: NOW + 90_000 });
    await expect(
      tooSoon.wallet.propose({
        type: "mintOffer.accept",
        mintOfferCid: "00d1",
      }),
    ).rejects.toMatchObject({ code: "SIGNING_REQUEST_EXPIRED" });
    await expect(
      tooSoon.wallet.propose({
        type: "transfer.accept",
        transferOfferCid: "00e1",
      }),
    ).rejects.toMatchObject({ code: "SIGNING_REQUEST_EXPIRED" });
    expect(tooSoon.env.ledger.prepareSubmission).not.toHaveBeenCalled();

    const expired = await organization({ offerDeadline: NOW - MINUTE });
    await expect(
      expired.wallet.propose({
        type: "transfer.accept",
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
      type: "burn.request",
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
        type: "burn.request",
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
      type: "burn.request",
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
});

describe("the capture", () => {
  const party = `acme::1220${"4".repeat(64)}`;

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
      action: "mintOffer.accept",
      contractId: "00d1",
      choiceContext: {},
    } as const;
    expect(
      bindingMatches(
        accept,
        { type: "mintOffer.accept", mintOfferCid: "00d1" },
        party,
        undefined,
      ),
    ).toBe(true);
    expect(
      bindingMatches(
        accept,
        { type: "mintOffer.accept", mintOfferCid: "00d2" },
        party,
        undefined,
      ),
    ).toBe(false);
    expect(
      bindingMatches(
        accept,
        { type: "mintOffer.reject", mintOfferCid: "00d1" },
        party,
        undefined,
      ),
    ).toBe(false);
    const preapproval = {
      action: "preapproval.create",
      operator: OPERATOR,
      receiver: party,
      instrumentAdmin: REGISTRAR,
      instrumentIds: ["CNTN"],
    } as const;
    const askedPreapproval = {
      type: "preapproval.create",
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
