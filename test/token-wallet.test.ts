/** The opinionated defaults: token-wallet rules and policy, ledger deduplication, error causes, describers. */
import { PreparedTransaction } from "@canton-network/core-ledger-proto";
import { describe, expect, it, vi } from "vitest";

import {
  CANTON_PRIVY_CIP103_PROTOCOL,
  CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
  CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS,
  CANTON_PRIVY_MAX_PREPARED_TTL_MS,
  base64ToBytes,
  bytesToBase64,
  describeCantonPrivySigningIntent,
  parseCantonPrivyTokenWalletCommand,
  type CantonPrivyCip103Account,
  type CantonPrivyCip103Command,
  type CantonPrivySigningIntent,
} from "../src/index.js";
import {
  CANTON_PRIVY_CIP103_DEDUPLICATION_MARGIN_MS,
  CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES,
  allowCantonPrivyCip103Choices,
  cantonPrivyTokenWalletPolicy,
  type CantonPrivyCip103ErrorEvent,
  type CantonPrivyCip103Read,
} from "../src/server.js";
import {
  createNodeSdkCip103Ledger,
  type CantonPrivyNodeSdkLedgerClient,
} from "../src/node-sdk.js";
import { classifyLedgerFailure } from "../src/internal/ledger-errors.js";
import { MINT_OFFER_REJECT_REASON } from "../src/internal/token-wallet.js";
import {
  createEd25519Key,
  buildPreparedTransaction,
  createTestBackend,
  createTestLedger,
  createTestPartyLedger,
  fromHex,
  type TestKey,
} from "./support.js";

const NOW = Date.parse("2026-11-20T12:00:00.000Z");
const iso = (offsetMs: number) => new Date(NOW + offsetMs).toISOString();
const DAY = 24 * 60 * 60_000;

const ADMIN = `registrar::1220${"1".repeat(64)}`;
const OPERATOR = `operator::1220${"2".repeat(64)}`;
const BOB = `bob::1220${"3".repeat(64)}`;
const ALICE = `alice::1220${"4".repeat(64)}`;
const ACCOUNT: CantonPrivyCip103Account = {
  partyId: ALICE,
  publicKeyBase64: "unused-by-the-rules",
};

const TRANSFER_FACTORY =
  "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory";
const TRANSFER_INSTRUCTION =
  "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferInstruction";
const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";
const ALLOCATION_FACTORY =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Service.AllocationFactory:AllocationFactory";
const BURN_REQUEST =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Burn:BurnRequest";
const PREAPPROVAL =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.TransferPreapproval:TransferPreapproval";
const LOCKED_AMULET = "#splice-amulet:Splice.Amulet:LockedAmulet";
const DSO = `DSO::1220${"5".repeat(64)}`;

const extraArgs = () => ({
  context: { values: { "some/key": { tag: "AV_Text", value: "x" } } },
  meta: { values: {} },
});

// The commands `@fairmint/canton-node-sdk` 0.0.286's `wallets/commands.js` builds, field for field.
const nodeSdk = {
  transfer: (
    overrides: { transfer?: Record<string, unknown> } & Record<
      string,
      unknown
    > = {},
  ): CantonPrivyCip103Command => {
    const { transfer, ...rest } = overrides;
    return {
      ExerciseCommand: {
        templateId: TRANSFER_FACTORY,
        contractId: "00fac",
        choice: "TransferFactory_Transfer",
        choiceArgument: {
          expectedAdmin: ADMIN,
          transfer: {
            sender: ALICE,
            receiver: BOB,
            amount: "12.5",
            instrumentId: { admin: ADMIN, id: "CNTN" },
            requestedAt: iso(-60_000),
            executeBefore: iso(DAY),
            inputHoldingCids: ["00c1", "00c2"],
            meta: {
              values: { "splice.lfdecentralizedtrust.org/reason": "rent" },
            },
            ...transfer,
          },
          extraArgs: extraArgs(),
          ...rest,
        },
      },
    };
  },
  instruction: (
    choice: string,
    argument: unknown = { extraArgs: extraArgs() },
  ): CantonPrivyCip103Command => ({
    ExerciseCommand: {
      templateId: TRANSFER_INSTRUCTION,
      contractId: "00ff",
      choice,
      choiceArgument: argument as Record<string, unknown>,
    },
  }),
  acceptMintOffer: (
    argument: unknown = { extraArgs: extraArgs() },
  ): CantonPrivyCip103Command => ({
    ExerciseCommand: {
      templateId: MINT_OFFER,
      contractId: "00d1",
      choice: "MintOffer_Accept",
      choiceArgument: argument as Record<string, unknown>,
    },
  }),
  rejectMintOffer: (
    argument: unknown = { reason: "Rejected by the holder", extraArgs: null },
  ): CantonPrivyCip103Command => ({
    ExerciseCommand: {
      templateId: MINT_OFFER,
      contractId: "00d1",
      choice: "MintOffer_Reject",
      choiceArgument: argument as Record<string, unknown>,
    },
  }),
  requestBurn: (
    overrides: { burn?: Record<string, unknown> } & Record<
      string,
      unknown
    > = {},
  ): CantonPrivyCip103Command => {
    const { burn, ...rest } = overrides;
    return {
      ExerciseCommand: {
        templateId: ALLOCATION_FACTORY,
        contractId: "00a1",
        choice: "AllocationFactory_RequestBurn",
        choiceArgument: {
          expectedAdmin: ADMIN,
          burn: {
            instrumentId: { admin: ADMIN, id: "CNTN" },
            amount: "3.0",
            holder: ALICE,
            reference: "holder-burn-20261120T120000Z-abc123",
            requestedAt: iso(-60_000),
            executeBefore: iso(7 * DAY),
            meta: { values: {} },
            ...burn,
          },
          holdingCids: ["00c1"],
          extraArgs: extraArgs(),
          ...rest,
        },
      },
    };
  },
  cancelBurn: (
    argument: unknown = { extraArgs: null },
  ): CantonPrivyCip103Command => ({
    ExerciseCommand: {
      templateId: BURN_REQUEST,
      contractId: "00b0",
      choice: "BurnRequest_Cancel",
      choiceArgument: argument as Record<string, unknown>,
    },
  }),
  createPreapproval: (
    overrides: Record<string, unknown> = {},
  ): CantonPrivyCip103Command => ({
    CreateCommand: {
      templateId: PREAPPROVAL,
      createArguments: {
        operator: OPERATOR,
        receiver: ALICE,
        instrumentAdmin: ADMIN,
        instrumentAllowances: [{ id: "CNTN" }],
        ...overrides,
      },
    },
  }),
  withdrawPreapproval: (
    argument: unknown = { actor: ALICE },
  ): CantonPrivyCip103Command => ({
    ExerciseCommand: {
      templateId: PREAPPROVAL,
      contractId: "00e0",
      choice: "TransferPreapproval_Withdraw",
      choiceArgument: argument as Record<string, unknown>,
    },
  }),
  // `ownerExpireLockCommand` (node-sdk's `reclaimLockedTokens`, for a Canton Coin lock no offer names).
  ownerExpireLock: (
    argument: unknown = {},
    choice = "LockedAmulet_OwnerExpireLockV2",
  ): CantonPrivyCip103Command => ({
    ExerciseCommand: {
      templateId: LOCKED_AMULET,
      contractId: "00a0",
      choice,
      choiceArgument: argument as Record<string, unknown>,
    },
  }),
};

const allow = allowCantonPrivyCip103Choices(
  CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES,
  { now: () => NOW },
);
const allowed = (command: CantonPrivyCip103Command) =>
  allow({ command, account: ACCOUNT });

describe("token-wallet rules", () => {
  it("allow every action node-sdk's createWallet builds, exactly as it builds it", () => {
    const commands = {
      transfer: nodeSdk.transfer(),
      accept: nodeSdk.instruction("TransferInstruction_Accept"),
      reject: nodeSdk.instruction("TransferInstruction_Reject"),
      withdraw: nodeSdk.instruction("TransferInstruction_Withdraw"),
      acceptMint: nodeSdk.acceptMintOffer(),
      rejectMint: nodeSdk.rejectMintOffer(),
      burn: nodeSdk.requestBurn(),
      cancelBurn: nodeSdk.cancelBurn(),
      preapprove: nodeSdk.createPreapproval(),
      preapproveAll: nodeSdk.createPreapproval({ instrumentAllowances: [] }),
      unpreapprove: nodeSdk.withdrawPreapproval(),
      releaseExpiredLock: nodeSdk.ownerExpireLock(),
      selfTransfer: nodeSdk.transfer({ transfer: { receiver: ALICE } }),
      noMemo: nodeSdk.transfer({ transfer: { meta: { values: {} } } }),
    };
    for (const [name, command] of Object.entries(commands)) {
      expect([name, allowed(command)]).toEqual([name, true]);
    }
    expect(CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES).toHaveLength(14);
  });

  it("allow every command reclaimLockedTokens submits: DA and Canton Coin withdrawals, and the owner's lock release", () => {
    // An expired offer is withdrawn like any other: the withdrawal has no deadline (DA's choice context, and Canton
    // Coin's, which names the DSO's rules and open round, are the registries' own and shown in full).
    const amuletContext = {
      context: {
        values: {
          "amulet-rules": { tag: "AV_ContractId", value: "00aa" },
          "open-round": { tag: "AV_ContractId", value: "00ab" },
        },
      },
      meta: { values: {} },
    };
    expect(allowed(nodeSdk.instruction("TransferInstruction_Withdraw"))).toBe(
      true,
    );
    expect(
      allowed(
        nodeSdk.instruction("TransferInstruction_Withdraw", {
          extraArgs: amuletContext,
        }),
      ),
    ).toBe(true);
    expect(allowed(nodeSdk.ownerExpireLock())).toBe(true);
    expect(
      parseCantonPrivyTokenWalletCommand(nodeSdk.ownerExpireLock()),
    ).toEqual({ action: "releaseExpiredLock", contractId: "00a0" });
    // Only that choice with its empty argument: no other LockedAmulet choice (the holders' unlock, the deprecated V1
    // expiry with its round, the DSO's expiry), no argument, no other template or command kind.
    const refused = [
      nodeSdk.ownerExpireLock({ openRoundCid: "00ab" }),
      nodeSdk.ownerExpireLock({ extra: 1 }),
      nodeSdk.ownerExpireLock(null),
      nodeSdk.ownerExpireLock([]),
      nodeSdk.ownerExpireLock(
        { openRoundCid: "00ab" },
        "LockedAmulet_OwnerExpireLock",
      ),
      nodeSdk.ownerExpireLock({}, "LockedAmulet_UnlockV2"),
      nodeSdk.ownerExpireLock({}, "LockedAmulet_ExpireAmuletV2"),
      nodeSdk.ownerExpireLock({}, "Archive"),
      {
        ExerciseCommand: {
          templateId: "#splice-amulet:Splice.Amulet:Amulet",
          contractId: "00a0",
          choice: "LockedAmulet_OwnerExpireLockV2",
          choiceArgument: {},
        },
      },
      {
        ExerciseByKeyCommand: {
          templateId: LOCKED_AMULET,
          contractKey: DSO,
          choice: "LockedAmulet_OwnerExpireLockV2",
          choiceArgument: {},
        },
      },
    ];
    for (const command of refused) {
      expect([JSON.stringify(command), allowed(command)]).toEqual([
        JSON.stringify(command),
        false,
      ]);
    }
  });

  it("refuse a transfer that is not the caller's, names no inputs or has another shape", () => {
    const refused = [
      nodeSdk.transfer({ transfer: { sender: BOB } }),
      nodeSdk.transfer({ transfer: { inputHoldingCids: [] } }),
      nodeSdk.transfer({ transfer: { inputHoldingCids: [""] } }),
      nodeSdk.transfer({ transfer: { amount: "0" } }),
      nodeSdk.transfer({ transfer: { amount: "-1" } }),
      nodeSdk.transfer({ transfer: { amount: "1e9" } }),
      nodeSdk.transfer({ transfer: { amount: "1.12345678901" } }),
      nodeSdk.transfer({ transfer: { executeBefore: iso(-1) } }),
      nodeSdk.transfer({ transfer: { executeBefore: iso(400 * DAY) } }),
      nodeSdk.transfer({ transfer: { requestedAt: iso(60 * 60_000) } }),
      nodeSdk.transfer({ transfer: { requestedAt: "yesterday" } }),
      nodeSdk.transfer({ expectedAdmin: BOB }),
      nodeSdk.transfer({ transfer: { extra: true } }),
      nodeSdk.transfer({ extra: true }),
      nodeSdk.transfer({ extraArgs: null }),
      nodeSdk.transfer({ transfer: { meta: { values: { reason: 1 } } } }),
      nodeSdk.transfer({
        transfer: { instrumentId: { admin: ADMIN, id: "CNTN", x: 1 } },
      }),
    ];
    for (const command of refused) expect(allowed(command)).toBe(false);
  });

  it("refuse a transfer whose requestedAt leaves no approval window before Splice's 24-hour limit", () => {
    const margin = 5 * 60_000;
    // Without a clock the rules read the real one: pin it to NOW for the boundary.
    const policy = cantonPrivyTokenWalletPolicy({ now: () => NOW });
    const check = (requestedAt: string) =>
      policy({
        command: nodeSdk.transfer({
          transfer: { requestedAt, executeBefore: iso(DAY) },
        }),
        account: ACCOUNT,
      });
    return Promise.all([
      expect(check(iso(-DAY + margin + 1))).resolves.toBe(true),
      expect(check(iso(-DAY + margin))).resolves.toBe(false),
      expect(check(iso(-DAY))).resolves.toBe(false),
      expect(check(iso(-2 * DAY))).resolves.toBe(false),
    ]);
  });

  it("refuse extra transfer meta keys, an oversized memo and a non-empty ExtraArgs.meta", () => {
    const memoKey = "splice.lfdecentralizedtrust.org/reason";
    const refused = [
      nodeSdk.transfer({
        transfer: {
          meta: {
            values: { "splice.lfdecentralizedtrust.org/tx-kind": "burn" },
          },
        },
      }),
      nodeSdk.transfer({
        transfer: {
          meta: {
            values: {
              [memoKey]: "rent",
              "splice.lfdecentralizedtrust.org/tx-kind": "burn",
            },
          },
        },
      }),
      nodeSdk.transfer({
        transfer: { meta: { values: { [memoKey]: "x".repeat(281) } } },
      }),
      nodeSdk.transfer({
        extraArgs: {
          context: { values: {} },
          meta: { values: { "splice.lfdecentralizedtrust.org/tx-kind": "x" } },
        },
      }),
      nodeSdk.acceptMintOffer({
        extraArgs: { context: { values: {} }, meta: { values: { k: "v" } } },
      }),
    ];
    for (const command of refused) expect(allowed(command)).toBe(false);
    expect(
      allowed(nodeSdk.transfer({ transfer: { meta: { values: {} } } })),
    ).toBe(true);
    expect(
      allowed(
        nodeSdk.transfer({
          transfer: { meta: { values: { [memoKey]: "x".repeat(280) } } },
        }),
      ),
    ).toBe(true);
  });

  it("refuse hidden characters in every signed text field", () => {
    const hiddenSamples = [
      "\u202E",
      "\u200B",
      "\u200D",
      "\u200E",
      "\u2060",
      "\uFEFF",
      "\u2066",
      "\u2069",
      "\u00AD",
      "\u0000",
      "\n",
      "\u0085",
      "\u2028",
    ];
    const memoKey = "splice.lfdecentralizedtrust.org/reason";
    for (const hidden of hiddenSamples) {
      const tainted = `x${hidden}y`;
      const commands: Record<string, CantonPrivyCip103Command> = {
        memo: nodeSdk.transfer({
          transfer: { meta: { values: { [memoKey]: tainted } } },
        }),
        receiver: nodeSdk.transfer({ transfer: { receiver: tainted } }),
        sender: nodeSdk.transfer({ transfer: { sender: tainted } }),
        instrumentId: nodeSdk.transfer({
          transfer: { instrumentId: { admin: ADMIN, id: tainted } },
        }),
        instrumentAdmin: nodeSdk.transfer({
          expectedAdmin: tainted,
          transfer: { instrumentId: { admin: tainted, id: "CNTN" } },
        }),
        holding: nodeSdk.transfer({
          transfer: { inputHoldingCids: [tainted] },
        }),
        contractId: {
          ExerciseCommand: {
            templateId: TRANSFER_INSTRUCTION,
            contractId: tainted,
            choice: "TransferInstruction_Accept",
            choiceArgument: { extraArgs: extraArgs() },
          },
        },
        reason: nodeSdk.rejectMintOffer({ reason: tainted, extraArgs: null }),
        burnHolder: nodeSdk.requestBurn({ burn: { holder: tainted } }),
        burnReference: nodeSdk.requestBurn({ burn: { reference: tainted } }),
        burnAdmin: nodeSdk.requestBurn({
          expectedAdmin: tainted,
          burn: { instrumentId: { admin: tainted, id: "CNTN" } },
        }),
        burnHolding: nodeSdk.requestBurn({ holdingCids: [tainted] }),
        preapprovalOperator: nodeSdk.createPreapproval({ operator: tainted }),
        preapprovalReceiver: nodeSdk.createPreapproval({ receiver: tainted }),
        preapprovalAdmin: nodeSdk.createPreapproval({
          instrumentAdmin: tainted,
        }),
        preapprovalInstrument: nodeSdk.createPreapproval({
          instrumentAllowances: [{ id: tainted }],
        }),
        withdrawActor: nodeSdk.withdrawPreapproval({ actor: tainted }),
      };
      for (const [field, command] of Object.entries(commands)) {
        expect([
          field,
          JSON.stringify(hidden),
          parseCantonPrivyTokenWalletCommand(command),
        ]).toEqual([field, JSON.stringify(hidden), null]);
        expect(allowed(command)).toBe(false);
      }
    }
    // The same commands without a hidden character are still allowed.
    expect(allowed(nodeSdk.transfer())).toBe(true);
    expect(allowed(nodeSdk.createPreapproval())).toBe(true);
  });

  it("refuse instrument ids that differ from what an approval shows (edge, repeated or non-space whitespace)", () => {
    for (const bad of [" TOKEN", "TOKEN ", "TOKEN  A", "TOKEN\u00A0A", " "]) {
      expect(
        allowed(
          nodeSdk.createPreapproval({ instrumentAllowances: [{ id: bad }] }),
        ),
      ).toBe(false);
      expect(allowed(nodeSdk.createPreapproval({ instrumentAdmin: bad }))).toBe(
        false,
      );
      expect(
        allowed(
          nodeSdk.transfer({
            transfer: { instrumentId: { admin: ADMIN, id: bad } },
          }),
        ),
      ).toBe(false);
    }
    expect(
      allowed(
        nodeSdk.createPreapproval({
          instrumentAllowances: [{ id: "TOKEN A" }],
        }),
      ),
    ).toBe(true);
  });

  it("refuse party ids and contract ids that are not Canton's format (any whitespace included)", () => {
    const badParties = [
      ` ${BOB}`,
      `${BOB} `,
      `bob ::1220${"3".repeat(64)}`,
      `bob::1220 ${"3".repeat(64)}`,
      `bob\u00A0::1220${"3".repeat(64)}`,
      `b\u2003ob::1220${"3".repeat(64)}`,
      "bob",
      `bob::1220${"G".repeat(64)}`,
    ];
    for (const bad of badParties) {
      const commands: Record<string, CantonPrivyCip103Command> = {
        receiver: nodeSdk.transfer({ transfer: { receiver: bad } }),
        sender: nodeSdk.transfer({ transfer: { sender: bad } }),
        expectedAdmin: nodeSdk.transfer({ expectedAdmin: bad }),
        instrumentAdmin: nodeSdk.transfer({
          expectedAdmin: bad,
          transfer: { instrumentId: { admin: bad, id: "CNTN" } },
        }),
        burnHolder: nodeSdk.requestBurn({ burn: { holder: bad } }),
        preapprovalOperator: nodeSdk.createPreapproval({ operator: bad }),
        preapprovalReceiver: nodeSdk.createPreapproval({ receiver: bad }),
        preapprovalAdmin: nodeSdk.createPreapproval({ instrumentAdmin: bad }),
        withdrawActor: nodeSdk.withdrawPreapproval({ actor: bad }),
      };
      for (const [field, command] of Object.entries(commands)) {
        expect([
          field,
          bad,
          parseCantonPrivyTokenWalletCommand(command),
        ]).toEqual([field, bad, null]);
      }
    }
    for (const bad of [
      " 00ff",
      "00ff ",
      "00 ff",
      "00ff\u00A0",
      "00FF",
      "cid-1",
      "",
    ]) {
      const commands: Record<string, CantonPrivyCip103Command> = {
        contractId: {
          ExerciseCommand: {
            templateId: TRANSFER_INSTRUCTION,
            contractId: bad,
            choice: "TransferInstruction_Accept",
            choiceArgument: { extraArgs: extraArgs() },
          },
        },
        factoryId: {
          ExerciseCommand: {
            ...nodeSdk.transfer().ExerciseCommand!,
            contractId: bad,
          },
        } as CantonPrivyCip103Command,
        holding: nodeSdk.transfer({
          transfer: { inputHoldingCids: ["00c1", bad] },
        }),
        burnHolding: nodeSdk.requestBurn({ holdingCids: [bad] }),
        preapproval: {
          ExerciseCommand: {
            ...nodeSdk.withdrawPreapproval().ExerciseCommand!,
            contractId: bad,
          },
        } as CantonPrivyCip103Command,
      };
      for (const [field, command] of Object.entries(commands)) {
        expect([
          field,
          bad,
          parseCantonPrivyTokenWalletCommand(command),
        ]).toEqual([field, bad, null]);
      }
    }
    expect(
      parseCantonPrivyTokenWalletCommand(nodeSdk.transfer()),
    ).not.toBeNull();
  });

  it("refuse a mint offer rejection with any reason but node-sdk's", () => {
    expect(MINT_OFFER_REJECT_REASON).toBe("Rejected by the holder");
    expect(allowed(nodeSdk.rejectMintOffer())).toBe(true);
    expect(
      allowed(
        nodeSdk.rejectMintOffer({ reason: "Changed my mind", extraArgs: null }),
      ),
    ).toBe(false);
  });

  it("refuse other shapes of the instruction, mint, burn and preapproval commands", () => {
    const refused = [
      nodeSdk.instruction("TransferInstruction_Accept", {}),
      nodeSdk.instruction("TransferInstruction_Accept", { extraArgs: null }),
      nodeSdk.instruction("TransferInstruction_Reject", {
        extraArgs: extraArgs(),
        receiver: BOB,
      }),
      nodeSdk.instruction("TransferInstruction_Unknown"),
      nodeSdk.acceptMintOffer({ extraArgs: extraArgs(), amount: "1e9" }),
      nodeSdk.rejectMintOffer({ reason: "x", extraArgs: extraArgs() }),
      nodeSdk.rejectMintOffer({ extraArgs: null }),
      nodeSdk.rejectMintOffer({ reason: "line\nbreak", extraArgs: null }),
      nodeSdk.requestBurn({ burn: { holder: BOB } }),
      nodeSdk.requestBurn({ holdingCids: [] }),
      nodeSdk.requestBurn({ burn: { amount: "0.0" } }),
      nodeSdk.requestBurn({ burn: { reference: "has spaces" } }),
      nodeSdk.requestBurn({ burn: { meta: { values: { note: "x" } } } }),
      nodeSdk.requestBurn({ expectedAdmin: BOB }),
      nodeSdk.requestBurn({ burn: { executeBefore: iso(-60_000) } }),
      nodeSdk.cancelBurn({ extraArgs: extraArgs() }),
      nodeSdk.cancelBurn({}),
      nodeSdk.createPreapproval({ receiver: BOB }),
      nodeSdk.createPreapproval({
        instrumentAllowances: Array.from({ length: 11 }, (_, i) => ({
          id: `T${String(i)}`,
        })),
      }),
      nodeSdk.createPreapproval({
        instrumentAllowances: [{ id: "CNTN" }, { id: "CNTN" }],
      }),
      nodeSdk.createPreapproval({ instrumentAllowances: [{ id: "A", x: 1 }] }),
      nodeSdk.createPreapproval({ extra: 1 }),
      nodeSdk.withdrawPreapproval({ actor: BOB }),
      nodeSdk.withdrawPreapproval({ actor: ALICE, extra: 1 }),
    ];
    for (const command of refused) {
      expect([JSON.stringify(command), allowed(command)]).toEqual([
        JSON.stringify(command),
        false,
      ]);
    }
  });

  it("refuse the package-ID form, a package preference, and any rule check that throws", () => {
    const body = nodeSdk.acceptMintOffer().ExerciseCommand as Record<
      string,
      unknown
    >;
    expect(
      allowed({
        ExerciseCommand: {
          ...body,
          templateId: "abc123:Utility.Registry.App.V0.Model.Mint:MintOffer",
        },
      }),
    ).toBe(false);
    expect(
      allow({
        command: nodeSdk.acceptMintOffer(),
        account: ACCOUNT,
        packageIdSelectionPreference: ["pkg"],
      }),
    ).toBe(false);
    const throwing = allowCantonPrivyCip103Choices([
      {
        templateId: MINT_OFFER,
        choice: "MintOffer_Accept",
        allows: () => {
          throw new Error("boom");
        },
      },
    ]);
    expect(
      throwing({ command: nodeSdk.acceptMintOffer(), account: ACCOUNT }),
    ).toBe(false);
  });

  it("reads each command back for apps", () => {
    expect(parseCantonPrivyTokenWalletCommand(nodeSdk.transfer())).toEqual(
      expect.objectContaining({
        action: "transfer",
        sender: ALICE,
        receiver: BOB,
        amount: "12.5",
        instrumentId: { admin: ADMIN, id: "CNTN" },
        memo: "rent",
        inputHoldingCids: ["00c1", "00c2"],
      }),
    );
    expect(
      parseCantonPrivyTokenWalletCommand(nodeSdk.withdrawPreapproval()),
    ).toEqual({
      action: "removeTransferPreapproval",
      contractId: "00e0",
      actor: ALICE,
    });
    expect(
      parseCantonPrivyTokenWalletCommand({
        ExerciseCommand: { templateId: "#a:B:C", contractId: "1", choice: "X" },
      }),
    ).toBeNull();
  });
});

describe("token-wallet policy", () => {
  it("refuses an app rule without allows next to a published rule with allows for the same choice", () => {
    for (const choice of [
      ["MintOffer_Reject", MINT_OFFER],
      ["BurnRequest_Cancel", BURN_REQUEST],
      ["TransferPreapproval_Withdraw", PREAPPROVAL],
    ] as const) {
      const loose = {
        templateId: choice[1] as `#${string}:${string}:${string}`,
        choice: choice[0],
      };
      expect(() => cantonPrivyTokenWalletPolicy({ rules: [loose] })).toThrow(
        /override the published argument check/u,
      );
      expect(() =>
        allowCantonPrivyCip103Choices([
          ...CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES,
          loose,
        ]),
      ).toThrow(/override the published argument check/u);
    }
    // With an allows predicate, or for an action the policy was narrowed away from, it is accepted.
    const own = {
      templateId: MINT_OFFER as `#${string}:${string}:${string}`,
      choice: "MintOffer_Reject",
      allows: () => true,
    };
    expect(() => cantonPrivyTokenWalletPolicy({ rules: [own] })).not.toThrow();
    expect(() =>
      cantonPrivyTokenWalletPolicy({
        actions: ["acceptMintOffer"],
        rules: [{ templateId: own.templateId, choice: "MintOffer_Reject" }],
      }),
    ).not.toThrow();
  });

  it("narrows to some actions, adds the app's rules and runs its async check last", async () => {
    const policy = cantonPrivyTokenWalletPolicy({
      actions: ["acceptMintOffer"],
      rules: [
        {
          templateId: "#my-app:My.Module:Note",
          create: true,
          allows: ({ argument, account }) =>
            (argument as { owner?: unknown }).owner === account.partyId,
        },
      ],
      now: () => NOW,
    });
    await expect(
      policy({ command: nodeSdk.acceptMintOffer(), account: ACCOUNT }),
    ).resolves.toBe(true);
    await expect(
      policy({ command: nodeSdk.transfer(), account: ACCOUNT }),
    ).resolves.toBe(false);
    await expect(
      policy({
        command: {
          CreateCommand: {
            templateId: "#my-app:My.Module:Note",
            createArguments: { owner: ALICE },
          },
        },
        account: ACCOUNT,
      }),
    ).resolves.toBe(true);
    // No account, no write.
    await expect(policy({ command: nodeSdk.acceptMintOffer() })).resolves.toBe(
      false,
    );

    const authorize = vi.fn(async () => false);
    const gated = cantonPrivyTokenWalletPolicy({ authorize, now: () => NOW });
    await expect(
      gated({ command: nodeSdk.transfer(), account: ACCOUNT }),
    ).resolves.toBe(false);
    expect(authorize).toHaveBeenCalledWith(
      expect.objectContaining({
        account: ACCOUNT,
        action: expect.objectContaining({ action: "transfer" }) as unknown,
      }),
    );
    expect(() =>
      cantonPrivyTokenWalletPolicy({
        actions: ["mintEverything" as "transfer"],
      }),
    ).toThrow(/Unknown token-wallet action/u);
  });

  it("narrows burn requests to a deadline window and UTC instants when the app asks", async () => {
    // apiv2's rule: node-sdk's 7-day default plus a day of slack, UTC instants only.
    const burn = { maxExecuteBeforeMs: 8 * DAY, requireUtcInstant: true };
    const policy = cantonPrivyTokenWalletPolicy({ burn, now: () => NOW });
    const loose = cantonPrivyTokenWalletPolicy({ now: () => NOW });
    const allowed = [
      nodeSdk.requestBurn(),
      nodeSdk.requestBurn({ burn: { executeBefore: iso(8 * DAY) } }),
      nodeSdk.requestBurn({
        burn: { executeBefore: "2026-11-27T12:00:00.123456Z" },
      }),
    ];
    for (const command of allowed) {
      await expect(policy({ command, account: ACCOUNT })).resolves.toBe(true);
    }
    const narrowed = [
      nodeSdk.requestBurn({ burn: { executeBefore: iso(8 * DAY + 1) } }),
      nodeSdk.requestBurn({ burn: { executeBefore: iso(30 * DAY) } }),
      nodeSdk.requestBurn({
        burn: { executeBefore: "2026-11-27T13:00:00+01:00" },
      }),
      nodeSdk.requestBurn({
        burn: { requestedAt: "2026-11-20T12:59:00+01:00" },
      }),
      nodeSdk.requestBurn({ burn: { executeBefore: "2026-11-27T12:00:00z" } }),
      nodeSdk.requestBurn({
        burn: { executeBefore: "2026-11-27T12:00:00.1234567Z" },
      }),
    ];
    for (const command of narrowed) {
      await expect(policy({ command, account: ACCOUNT })).resolves.toBe(false);
    }
    // The default rule still allows what is valid ISO-8601 within a year.
    await expect(
      loose({
        command: narrowed[1] as CantonPrivyCip103Command,
        account: ACCOUNT,
      }),
    ).resolves.toBe(true);
    // Each option alone.
    await expect(
      cantonPrivyTokenWalletPolicy({
        burn: { requireUtcInstant: true },
        now: () => NOW,
      })({
        command: narrowed[1] as CantonPrivyCip103Command,
        account: ACCOUNT,
      }),
    ).resolves.toBe(true);
    await expect(
      cantonPrivyTokenWalletPolicy({
        burn: { maxExecuteBeforeMs: 8 * DAY },
        now: () => NOW,
      })({
        command: narrowed[2] as CantonPrivyCip103Command,
        account: ACCOUNT,
      }),
    ).resolves.toBe(true);
    // Other actions are untouched.
    await expect(
      policy({ command: nodeSdk.transfer(), account: ACCOUNT }),
    ).resolves.toBe(true);
    for (const bad of [
      { maxExecuteBeforeMs: 0 },
      { maxExecuteBeforeMs: 1.5 },
      { maxExecuteBeforeMs: 367 * DAY },
      { requireUtcInstant: "yes" as unknown as boolean },
      null as unknown as { maxExecuteBeforeMs: number },
      [{ maxExecuteBeforeMs: 8 * DAY }] as unknown as {
        maxExecuteBeforeMs: number;
      },
      // A misspelt key fails rather than leaving the window unapplied.
      { maxExecuteBefore: 8 * DAY } as unknown as {
        maxExecuteBeforeMs: number;
      },
    ]) {
      expect(() => cantonPrivyTokenWalletPolicy({ burn: bad })).toThrow(
        /burn/u,
      );
    }
  });

  it("the backend's tokenWallet.burn narrows its default policy", async () => {
    const key = await createEd25519Key();
    const { backend } = await createTestBackend({
      defaultPolicy: true,
      now: () => NOW,
      tokenWallet: { burn: { maxExecuteBeforeMs: 8 * DAY } },
    });
    const prepare = (commandId: string, executeBefore: string) =>
      backend.handle(
        envelope("prepare", key, {
          commandId,
          command: nodeSdk.requestBurn({
            burn: { holder: key.partyId, executeBefore },
          }),
        }),
        { type: "session" },
      );
    await expect(prepare("burn-1", iso(30 * DAY))).resolves.toMatchObject({
      status: 400,
      body: { error: { code: -32000, message: "Command not allowed." } },
    });
    const ok = await prepare("burn-2", iso(7 * DAY));
    expect(ok.status).toBe(200);
  });

  it("the backend refuses tokenWallet with authorizeCommand, and a tokenWallet that is not an object of burn", async () => {
    for (const tokenWallet of [{ burn: { maxExecuteBeforeMs: 8 * DAY } }, {}]) {
      // createTestBackend passes the token-wallet rules as authorizeCommand unless defaultPolicy is set.
      await expect(createTestBackend({ tokenWallet })).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message: expect.stringMatching(/authorizeCommand/u),
      });
    }
    for (const tokenWallet of [
      "narrow",
      null,
      [],
      { burns: { maxExecuteBeforeMs: 8 * DAY } },
    ]) {
      await expect(
        createTestBackend({
          defaultPolicy: true,
          tokenWallet: tokenWallet as never,
        }),
      ).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
        message: expect.stringMatching(/tokenWallet/u),
      });
    }
    // The burn window itself is checked at construction too.
    await expect(
      createTestBackend({
        defaultPolicy: true,
        tokenWallet: { burn: { maxExecuteBeforeMs: 0 } },
      }),
    ).rejects.toThrow(/burn/u);
  });

  it("refuses a preapproval the party already holds, and refuses when the read fails", async () => {
    const preapproval = (instrumentIds: readonly string[]) => ({
      contractEntry: {
        JsActiveContract: {
          createdEvent: {
            contractId: "00e0",
            signatories: [ALICE],
            createArgument: {
              operator: OPERATOR,
              receiver: ALICE,
              instrumentAdmin: ADMIN,
              instrumentAllowances: instrumentIds.map((id) => ({ id })),
            },
          },
        },
      },
    });
    let existing: unknown[] = [];
    let fail = false;
    const reads: CantonPrivyCip103Read[] = [];
    const ledger = {
      read: vi.fn(async (input: CantonPrivyCip103Read) => {
        reads.push(input);
        if (fail) throw { status: 503 };
        return input.resource === "/v2/state/ledger-end"
          ? { offset: 9 }
          : existing;
      }),
    };
    const policy = cantonPrivyTokenWalletPolicy({ ledger, now: () => NOW });
    const create = (ids: readonly string[]) =>
      policy({
        command: nodeSdk.createPreapproval({
          instrumentAllowances: ids.map((id) => ({ id })),
        }),
        account: ACCOUNT,
      });

    await expect(create(["CNTN"])).resolves.toBe(true);
    expect(reads[1]).toMatchObject({
      requestMethod: "post",
      resource: "/v2/state/active-contracts",
      body: { activeAtOffset: 9 },
    });
    existing = [preapproval(["CNTN", "OTHER"])];
    await expect(create(["CNTN"])).resolves.toBe(false);
    await expect(create(["NEW"])).resolves.toBe(true);
    await expect(create([])).resolves.toBe(true);
    existing = [preapproval([])];
    await expect(create(["NEW"])).resolves.toBe(false);
    existing = [{ contractEntry: { JsActiveContract: {} } }];
    await expect(create(["NEW"])).resolves.toBe(false);
    // Recognized non-active entries are skipped; an empty or unknown entry is unreadable, so the create is refused.
    for (const variant of [
      "JsIncompleteAssigned",
      "JsIncompleteUnassigned",
      "JsEmpty",
    ]) {
      existing = [{ contractEntry: { [variant]: {} } }];
      await expect(create(["NEW"])).resolves.toBe(true);
    }
    for (const entry of [
      { contractEntry: {} },
      { contractEntry: { JsSomethingNew: {} } },
      { contractEntry: null },
      {},
    ]) {
      existing = [entry];
      await expect(create(["NEW"])).resolves.toBe(false);
    }
    existing = [
      { contractEntry: { JsIncompleteAssigned: {} } },
      { contractEntry: {} },
    ];
    await expect(create(["NEW"])).resolves.toBe(false);
    fail = true;
    await expect(create(["NEW"])).resolves.toBe(false);
    // Other commands read nothing.
    const before = ledger.read.mock.calls.length;
    await expect(
      policy({ command: nodeSdk.acceptMintOffer(), account: ACCOUNT }),
    ).resolves.toBe(true);
    expect(ledger.read.mock.calls.length).toBe(before);
  });
});

// ---------------------------------------------------------------------------

type Backend = Awaited<ReturnType<typeof createTestBackend>>["backend"];

function envelope(
  op: string,
  key: TestKey,
  params: unknown,
): Record<string, unknown> {
  return {
    protocol: CANTON_PRIVY_CIP103_PROTOCOL,
    version: CANTON_PRIVY_CIP103_PROTOCOL_VERSION,
    op,
    account: { partyId: key.partyId, publicKeyBase64: key.publicKeyBase64 },
    params,
  };
}

async function prepareAndExecute(
  backend: Backend,
  key: TestKey,
  command: CantonPrivyCip103Command,
  commandId = "cmd-1",
) {
  const prepared = await backend.handle(
    envelope("prepare", key, { commandId, command }),
    { type: "session" },
  );
  if (!("result" in prepared.body)) return prepared;
  const op = prepared.body.result as {
    operationId: string;
    requestId: string;
    bindingToken: string;
    payloadHex: string;
  };
  const submission = {
    operationId: op.operationId,
    requestId: op.requestId,
    bindingToken: op.bindingToken,
    publicKeyBase64: key.publicKeyBase64,
    signatureBase64: bytesToBase64(await key.sign(fromHex(op.payloadHex))),
  };
  return backend.handle(envelope("execute", key, submission), {
    type: "session",
  });
}

/** A command node-sdk would build for `key`'s party. */
function mintAccept(): CantonPrivyCip103Command {
  return nodeSdk.acceptMintOffer();
}

describe("backend defaults", () => {
  it("passes a failed or unreadable coverage read to onError, still answering not-allowed", async () => {
    const key = await createEd25519Key();
    const events: Parameters<
      NonNullable<Parameters<typeof createTestBackend>[0]>["onError"] & object
    >[0][] = [];
    const { backend, ledger } = await createTestBackend({
      defaultPolicy: true,
      onError: (event) => {
        events.push(event);
      },
    });
    const run = (commandId: string) =>
      backend.handle(
        envelope("prepare", key, {
          commandId,
          command: nodeSdk.createPreapproval({ receiver: key.partyId }),
        }),
        { type: "session" },
      );
    const reads = ledger.read.getMockImplementation();
    const down = { status: 503 };
    ledger.read.mockRejectedValue(down);
    await expect(run("cmd-1")).resolves.toMatchObject({
      status: 400,
      body: { error: { code: -32000, message: "Command not allowed." } },
    });
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ code: -32000, category: "not-allowed" });
    expect(events[0]?.cause).toBe(down);

    ledger.read.mockImplementation(async (input) =>
      input.resource === "/v2/state/ledger-end"
        ? { offset: 9 }
        : [{ contractEntry: {} }],
    );
    await expect(run("cmd-2")).resolves.toMatchObject({
      body: { error: { code: -32000 } },
    });
    expect(events).toHaveLength(2);
    expect(String((events[1]?.cause as Error).message)).toMatch(
      /Unreadable active-contracts response/u,
    );

    // A plain refusal has no cause.
    if (reads) ledger.read.mockImplementation(reads);
    await backend.handle(
      envelope("prepare", key, {
        commandId: "cmd-3",
        command: nodeSdk.transfer(),
      }),
      { type: "session" },
    );
    expect(events[2]).toMatchObject({ code: -32000 });
    expect(events[2]).not.toHaveProperty("cause");
  });

  it("uses the token-wallet policy when authorizeCommand is left out", async () => {
    const key = await createEd25519Key();
    const { backend, ledger } = await createTestBackend({
      defaultPolicy: true,
    });
    await expect(
      prepareAndExecute(backend, key, mintAccept()),
    ).resolves.toMatchObject({ status: 200 });
    // A transfer from someone else's party is refused before the ledger is asked.
    const refused = await backend.handle(
      envelope("prepare", key, {
        commandId: "cmd-2",
        command: nodeSdk.transfer(),
      }),
      { type: "session" },
    );
    expect(refused).toMatchObject({
      status: 400,
      body: {
        error: {
          code: -32000,
          message: "Command not allowed.",
          data: { category: "not-allowed", submitted: false },
        },
      },
    });
    expect(ledger.prepareSubmission).toHaveBeenCalledTimes(1);
  });

  it("asks the ledger to deduplicate every execute for the token's lifetime plus the margin", async () => {
    const key = await createEd25519Key();
    const standard = await createTestBackend();
    await prepareAndExecute(standard.backend, key, mintAccept());
    expect(standard.ledger.executeSubmissionAndWait).toHaveBeenCalledWith(
      expect.objectContaining({ deduplicationPeriodMs: 10 * 60_000 }),
    );
    expect(CANTON_PRIVY_CIP103_DEDUPLICATION_MARGIN_MS).toBe(5 * 60_000);

    const short = await createTestBackend({ ttlMs: 60_000 });
    await prepareAndExecute(short.backend, key, mintAccept());
    expect(short.ledger.executeSubmissionAndWait).toHaveBeenCalledWith(
      expect.objectContaining({ deduplicationPeriodMs: 6 * 60_000 }),
    );
  });

  it("gives allocate the key, the multi-hash and the party hint", async () => {
    const key = await createEd25519Key("carol");
    const partyLedger = createTestPartyLedger();
    const { backend } = await createTestBackend({ partyLedger });
    const prepared = await backend.handle(
      envelope("prepareParty", key, { requestId: "r-1", partyHint: "carol" }),
      { type: "session" },
    );
    const op = (prepared.body as { result: Record<string, string> }).result;
    await backend.handle(
      envelope("allocateParty", key, {
        operationId: op["operationId"],
        requestId: op["requestId"],
        bindingToken: op["bindingToken"],
        publicKeyBase64: key.publicKeyBase64,
        signatureBase64: bytesToBase64(
          await key.sign(fromHex(op["payloadHex"] ?? "")),
        ),
      }),
      { type: "session" },
    );
    const [input] = partyLedger.allocate.mock.calls[0] ?? [];
    expect(input).toMatchObject({
      partyId: key.partyId,
      partyHint: "carol",
      multiHashHex: op["payloadHex"],
    });
    expect(input?.publicKeyBase64).toMatch(/^MCowBQYDK2VwAyEA/u);
  });
});

describe("error causes", () => {
  /** node-sdk's `ApiError`: the participant's status and its Canton error body as `context`. */
  function apiError(
    status: number,
    code: string,
    grpcCodeValue: number,
    name = "ApiError",
  ) {
    const error = new Error(
      `${code}: contract 00secret of alice::1220... not found`,
    );
    error.name = name;
    return Object.assign(error, {
      status,
      context: { code, grpcCodeValue, cause: "details" },
    });
  }

  async function prepareFailure(error: unknown) {
    const key = await createEd25519Key();
    const ledger = createTestLedger();
    ledger.prepareSubmission.mockRejectedValueOnce(error);
    const events: CantonPrivyCip103ErrorEvent[] = [];
    const { backend } = await createTestBackend({
      ledger,
      onError: (event) => events.push(event),
    });
    const response = await backend.handle(
      envelope("prepare", key, { commandId: "cmd", command: mintAccept() }),
      { type: "session" },
    );
    return { response, events, key };
  }

  it("reads the Canton error ID only from the participant's body, never from an Error's own code", async () => {
    const own = (code: string, status: number, name: string) =>
      Object.assign(new Error("failed"), { code, status, name });
    const idOf = async (error: unknown) => {
      const { response } = await prepareFailure(error);
      const data = (
        response.body as { error?: { data?: Record<string, unknown> } }
      ).error?.data;
      return data?.["cantonErrorId"];
    };
    expect(await idOf(own("API_ERROR", 500, "ApiError"))).toBeUndefined();
    expect(await idOf(own("NETWORK_ERROR", 0, "NetworkError"))).toBeUndefined();
    expect(
      await idOf(own("TRANSPORT_INVALID_RESPONSE", 0, "CantonPrivyError")),
    ).toBeUndefined();
    // A bare port-thrown object keeps working, and so does the participant's body.
    expect(await idOf({ status: 400, code: "INVALID_ARGUMENT" })).toBe(
      "INVALID_ARGUMENT",
    );
    expect(await idOf(apiError(404, "CONTRACT_NOT_FOUND", 5))).toBe(
      "CONTRACT_NOT_FOUND",
    );
  });

  it("maps ledger refusals at prepare to their CIP-0103 codes with a bounded category", async () => {
    const cases: [unknown, number, string, string?][] = [
      [apiError(400, "INVALID_ARGUMENT", 3), -32602, "invalid-command"],
      [
        apiError(404, "CONTRACT_NOT_FOUND", 5),
        -32003,
        "ledger-rejected",
        "CONTRACT_NOT_FOUND",
      ],
      [apiError(400, "PACKAGE_SELECTION_FAILED", 9), -32003, "ledger-rejected"],
      [apiError(429, "RESOURCE_EXHAUSTED", 8), -32005, "rate-limited"],
      [apiError(503, "SERVICE_NOT_RUNNING", 14), -32603, "unavailable"],
      [
        Object.assign(new Error("Unrecognized key: reassignmentCosts"), {
          name: "ValidationError",
        }),
        -32603,
        "schema",
      ],
      [
        Object.assign(new Error("timed out"), { name: "TimeoutError" }),
        -32603,
        "timeout",
      ],
      [new Error("anything"), -32603, "unknown"],
    ];
    for (const [error, code, category, cantonErrorId] of cases) {
      const { response, events } = await prepareFailure(error);
      expect(response.body).toMatchObject({
        error: {
          code,
          data: {
            category,
            submitted: false,
            ...(cantonErrorId ? { cantonErrorId } : {}),
          },
        },
      });
      // The port's message (which may name contracts and parties) never reaches the response.
      expect(JSON.stringify(response.body)).not.toContain("00secret");
      expect(events).toHaveLength(1);
      expect(events[0]).toMatchObject({ op: "prepare", code, category });
      expect(events[0]?.cause).toBe(error);
    }
  });

  it("does not let an async onError hook's rejection escape", async () => {
    const unhandled: unknown[] = [];
    const listener = (reason: unknown) => unhandled.push(reason);
    process.on("unhandledRejection", listener);
    try {
      const key = await createEd25519Key();
      const { backend } = await createTestBackend({
        authorizeCommand: () => false,
        onError: async () => {
          throw new Error("async logger down");
        },
      });
      const response = await backend.handle(
        envelope("prepare", key, { commandId: "cmd", command: mintAccept() }),
        { type: "session" },
      );
      expect(response.body).toMatchObject({ error: { code: -32000 } });
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", listener);
    }
  });

  it("calls a duplicate only when Canton's error ID says so", async () => {
    const make = (status: number | undefined, code?: string, grpc?: number) =>
      Object.assign(new Error("x"), {
        name: "ApiError",
        ...(status !== undefined ? { status } : {}),
        context: {
          ...(code !== undefined ? { code } : {}),
          ...(grpc !== undefined ? { grpcCodeValue: grpc } : {}),
        },
      });
    for (const id of [
      "DUPLICATE_COMMAND",
      "SUBMISSION_ALREADY_IN_FLIGHT",
      "DUPLICATE_COMMAND_FOR_SUBMISSION",
    ]) {
      expect(classifyLedgerFailure(make(409, id, 6)).category).toBe(
        "duplicate",
      );
      expect(classifyLedgerFailure(make(undefined, id)).category).toBe(
        "duplicate",
      );
    }
    // 409 and ALREADY_EXISTS are used for overload too: SEQUENCER_BACKPRESSURE is unavailable, not a duplicate.
    for (const id of ["SEQUENCER_BACKPRESSURE", "PARTICIPANT_BACKPRESSURE"]) {
      expect(classifyLedgerFailure(make(409, id, 6)).category).toBe(
        "unavailable",
      );
    }
    // A bare conflict, or one with another ID, is not known to be a duplicate or a refusal.
    expect(classifyLedgerFailure(make(409)).category).toBe("unknown");
    expect(classifyLedgerFailure({ status: 409 }).category).toBe("unknown");
    expect(classifyLedgerFailure(make(undefined, undefined, 6)).category).toBe(
      "unknown",
    );
    expect(classifyLedgerFailure(make(409, "SOMETHING_ELSE", 6)).category).toBe(
      "unknown",
    );

    // At execute: -32002 for all of them, and "do not resubmit" only for a confirmed duplicate.
    const key = await createEd25519Key();
    const run = async (error: unknown) => {
      const ledger = createTestLedger();
      ledger.executeSubmissionAndWait.mockRejectedValueOnce(error);
      const { backend } = await createTestBackend({ ledger });
      return (await prepareAndExecute(backend, key, mintAccept())).body as {
        error: { code: number; message: string };
      };
    };
    const confirmed = await run(make(409, "DUPLICATE_COMMAND", 6));
    expect(confirmed.error.message).toContain("Do not resubmit");
    for (const error of [make(409, "SEQUENCER_BACKPRESSURE", 6), make(409)]) {
      const body = await run(error);
      expect(body.error.code).toBe(-32002);
      expect(body.error.message).not.toContain("Do not resubmit");
    }
  });

  it("reports why to onError for refusals too, and ignores a throwing hook", async () => {
    const key = await createEd25519Key();
    const events: CantonPrivyCip103ErrorEvent[] = [];
    const policyError = new Error("feature flag store down");
    const { backend } = await createTestBackend({
      authorizeCommand: () => {
        throw policyError;
      },
      onError: (event) => {
        events.push(event);
        throw new Error("logger down");
      },
    });
    const response = await backend.handle(
      envelope("prepare", key, { commandId: "cmd", command: mintAccept() }),
      { type: "session" },
    );
    expect(response.body).toMatchObject({
      error: { code: -32603, message: "The command policy failed." },
    });
    expect(events).toEqual([
      expect.objectContaining({
        op: "prepare",
        partyId: key.partyId,
        code: -32603,
        cause: policyError,
      }),
    ]);
  });

  it("classifies execute failures: a refusal is -32003, a duplicate or anything else -32002", async () => {
    const key = await createEd25519Key();
    const run = async (error: unknown) => {
      const ledger = createTestLedger();
      ledger.executeSubmissionAndWait.mockRejectedValueOnce(error);
      const { backend } = await createTestBackend({ ledger });
      return (await prepareAndExecute(backend, key, mintAccept())).body;
    };
    await expect(
      run(apiError(404, "CONTRACT_NOT_FOUND", 5)),
    ).resolves.toMatchObject({
      error: {
        code: -32003,
        message: "The ledger rejected the transaction (CONTRACT_NOT_FOUND).",
        data: { category: "ledger-rejected", commandId: "cmd-1" },
      },
    });
    // A replay on another instance, or a retry of an operation that ran: never "rejected, nothing happened".
    await expect(
      run(apiError(409, "DUPLICATE_COMMAND", 6)),
    ).resolves.toMatchObject({
      error: {
        code: -32002,
        data: { category: "duplicate", cantonErrorId: "DUPLICATE_COMMAND" },
      },
    });
    await expect(
      run(Object.assign(new Error("socket hang up"), { name: "NetworkError" })),
    ).resolves.toMatchObject({
      error: { code: -32002, data: { category: "unavailable" } },
    });
    await expect(
      run({ code: -32003, message: "INSUFFICIENT_FUNDS" }),
    ).resolves.toMatchObject({
      error: {
        code: -32003,
        message: "INSUFFICIENT_FUNDS",
        data: { category: "ledger-rejected", commandId: "cmd-1" },
      },
    });
    // The participant did not give a definite answer: the command may have run, so never -32003.
    await expect(
      run(
        Object.assign(apiError(400, "INVALID_ARGUMENT", 3), {
          context: {
            code: "INVALID_ARGUMENT",
            grpcCodeValue: 3,
            definiteAnswer: false,
          },
        }),
      ),
    ).resolves.toMatchObject({
      error: { code: -32002, data: { category: "unknown" } },
    });
    // node-sdk's UnknownMutationOutcomeError keeps the original on `cause`: still -32002, with the diagnostics.
    await expect(
      run(
        Object.assign(new Error("unknown outcome"), {
          name: "UnknownMutationOutcomeError",
          cause: apiError(400, "CONTRACT_NOT_FOUND", 5),
        }),
      ),
    ).resolves.toMatchObject({
      error: {
        code: -32002,
        data: {
          category: "unknown",
          cantonErrorId: "CONTRACT_NOT_FOUND",
          status: 400,
        },
      },
    });
  });

  it("answers a custom port's CIP-0103 error at prepare with the sanitized data", async () => {
    const { response } = await prepareFailure({
      code: -32003,
      message: "INSUFFICIENT_FUNDS",
      data: { secret: "leak" },
    });
    expect(response.body).toMatchObject({
      error: {
        code: -32003,
        message: "INSUFFICIENT_FUNDS",
        data: { category: "unknown", submitted: false },
      },
    });
    expect(JSON.stringify(response.body)).not.toContain("leak");
  });

  it("reads definiteAnswer and nested causes without trusting them blindly", () => {
    const rejection = (extra: Record<string, unknown> = {}) =>
      Object.assign(new Error("x"), {
        name: "ApiError",
        status: 400,
        context: { code: "CONTRACT_NOT_FOUND", grpcCodeValue: 5, ...extra },
      });
    expect(classifyLedgerFailure(rejection()).category).toBe("ledger-rejected");
    expect(
      classifyLedgerFailure(rejection({ definiteAnswer: false })).category,
    ).toBe("unknown");
    expect(
      classifyLedgerFailure(rejection({ definite_answer: false })).category,
    ).toBe("unknown");
    expect(
      classifyLedgerFailure({ status: 400, definiteAnswer: false }).category,
    ).toBe("unknown");
    expect(
      classifyLedgerFailure(rejection({ definiteAnswer: true })).category,
    ).toBe("ledger-rejected");
    // A plain wrapper's cause is read for diagnostics (depth at most 3).
    const wrap = (cause: unknown) => Object.assign(new Error("w"), { cause });
    expect(
      classifyLedgerFailure(wrap(wrap(wrap(rejection())))).cantonErrorId,
    ).toBe("CONTRACT_NOT_FOUND");
    expect(
      classifyLedgerFailure(wrap(wrap(wrap(wrap(rejection()))))).cantonErrorId,
    ).toBeUndefined();
    // A circular cause terminates, and a duplicate under an unknown outcome stays a duplicate.
    const loop: { name: string; cause?: unknown } = {
      name: "UnknownMutationOutcomeError",
    };
    loop.cause = loop;
    expect(classifyLedgerFailure(loop).category).toBe("unknown");
    expect(
      classifyLedgerFailure(
        Object.assign(new Error("u"), {
          name: "UnknownMutationOutcomeError",
          cause: Object.assign(new Error("d"), {
            status: 409,
            context: { code: "DUPLICATE_COMMAND" },
          }),
        }),
      ).category,
    ).toBe("duplicate");
  });

  it("deduplicates for the verified operation's lifetime, not just this instance's TTL", async () => {
    const key = await createEd25519Key();
    // A fixed clock: the lifetime runs from the clock reading before the ledger's prepare, so a moving clock would trim
    // the issued lifetime by the prepare's duration.
    const long = await createTestBackend({
      ttlMs: 15 * 60_000,
      now: () => NOW,
    });
    const short = await createTestBackend({ ttlMs: 60_000, now: () => NOW });
    const prepared = await long.backend.handle(
      envelope("prepare", key, {
        commandId: "cmd-mixed",
        command: mintAccept(),
      }),
      { type: "session" },
    );
    const op = (prepared.body as { result: Record<string, string> }).result;
    await short.backend.handle(
      envelope("execute", key, {
        operationId: op["operationId"],
        requestId: op["requestId"],
        bindingToken: op["bindingToken"],
        publicKeyBase64: key.publicKeyBase64,
        signatureBase64: bytesToBase64(
          await key.sign(fromHex(op["payloadHex"]!)),
        ),
      }),
      { type: "session" },
    );
    // Prepared for 15 minutes elsewhere, executed here with a 1 minute TTL: 15 + 5 minutes, not 1 + 5.
    expect(short.ledger.executeSubmissionAndWait).toHaveBeenCalledWith(
      expect.objectContaining({ deduplicationPeriodMs: 20 * 60_000 }),
    );
  });
});

describe("createNodeSdkCip103Ledger", () => {
  function fakeClient(
    answer: (url: string, body: unknown) => unknown = () => ({}),
  ) {
    const posts: { url: string; body: unknown }[] = [];
    const options: unknown[] = [];
    const gets: string[] = [];
    const client: CantonPrivyNodeSdkLedgerClient = {
      getApiUrl: () => "https://participant.example",
      makeGetRequest: async <T>(url: string) => {
        gets.push(url);
        return { offset: 7 } as T;
      },
      makePostRequest: async <T, Body = unknown>(
        url: string,
        body: Body,
        _config?: unknown,
        requestOptions?: unknown,
      ) => {
        posts.push({ url, body });
        options.push(requestOptions);
        return answer(url, body) as T;
      },
    };
    return { client, posts, gets, options };
  }

  it("prepares as the party, executes with the backend's deduplication period, and reads", async () => {
    const { client, posts, gets } = fakeClient((url) =>
      url.endsWith("/prepare")
        ? {
            preparedTransaction: "dHg=",
            preparedTransactionHash: bytesToBase64(new Uint8Array([1, 2, 255])),
            hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
            costEstimation: { reassignmentCosts: [] },
          }
        : url.endsWith("/executeAndWait")
          ? { updateId: "u-1", completionOffset: 12 }
          : [],
    );
    const ledger = createNodeSdkCip103Ledger({
      ledgerClient: client,
      userId: "app-user",
    });
    await expect(
      ledger.prepareSubmission({
        partyId: ALICE,
        commandId: "cmd-1",
        command: mintAccept(),
        disclosedContracts: [],
        synchronizerId: "sync::1220",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      }),
    ).resolves.toEqual({
      preparedTransaction: "dHg=",
      preparedTransactionHashHex: "0102ff",
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    expect(posts[0]).toEqual({
      url: "https://participant.example/v2/interactive-submission/prepare",
      body: {
        userId: "app-user",
        commandId: "cmd-1",
        commands: [mintAccept()],
        actAs: [ALICE],
        readAs: [],
        synchronizerId: "sync::1220",
        disclosedContracts: [],
        packageIdSelectionPreference: [],
        verboseHashing: false,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      },
    });
    // Without a maxRecordTime the body has no such key.
    expect("maxRecordTime" in (posts[0]!.body as object)).toBe(false);
    await expect(
      ledger.executeSubmissionAndWait({
        partyId: ALICE,
        publicKeyFingerprint: "1220ab",
        signatureBase64: "c2ln",
        preparedTransaction: "dHg=",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        submissionId: "op-1",
        deduplicationPeriodMs: 600_000,
      }),
    ).resolves.toEqual({ updateId: "u-1", completionOffset: 12 });
    expect(posts[1]).toEqual({
      url: "https://participant.example/v2/interactive-submission/executeAndWait",
      body: {
        userId: "app-user",
        preparedTransaction: "dHg=",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        submissionId: "op-1",
        deduplicationPeriod: {
          DeduplicationDuration: { value: { seconds: 600, nanos: 0 } },
        },
        partySignatures: {
          signatures: [
            {
              party: ALICE,
              signatures: [
                {
                  signature: "c2ln",
                  signedBy: "1220ab",
                  format: "SIGNATURE_FORMAT_RAW",
                  signingAlgorithmSpec: "SIGNING_ALGORITHM_SPEC_ED25519",
                },
              ],
            },
          ],
        },
      },
    });
    await expect(
      ledger.read({ requestMethod: "get", resource: "/v2/state/ledger-end" }),
    ).resolves.toEqual({ offset: 7 });
    expect(gets).toEqual(["https://participant.example/v2/state/ledger-end"]);
  });

  it("prepares under the backend's scheme and forwards maxRecordTime exactly under V3", async () => {
    // The backend owns the scheme: the port has no scheme of its own and sends what each call names.
    const v2 = fakeClient(() => ({
      preparedTransaction: "dHg=",
      preparedTransactionHash: bytesToBase64(new Uint8Array([1, 2, 255])),
    }));
    await expect(
      createNodeSdkCip103Ledger({
        ledgerClient: v2.client,
        userId: "app-user",
      }).prepareSubmission({
        partyId: ALICE,
        commandId: "cmd-2",
        command: mintAccept(),
        disclosedContracts: [],
        synchronizerId: "sync::1220",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      }),
      // A participant that names no scheme answered under the requested one.
    ).resolves.toMatchObject({
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    expect(v2.posts[0]!.body).toMatchObject({
      actAs: [ALICE],
      readAs: [],
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    expect("maxRecordTime" in (v2.posts[0]!.body as object)).toBe(false);

    const { client, posts } = fakeClient(() => ({
      preparedTransaction: "dHg=",
      preparedTransactionHash: bytesToBase64(new Uint8Array([1, 2, 255])),
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
    }));
    const ledger = createNodeSdkCip103Ledger({
      ledgerClient: client,
      userId: "app-user",
    });
    await ledger.prepareSubmission({
      partyId: ALICE,
      commandId: "cmd-2",
      command: mintAccept(),
      disclosedContracts: [],
      synchronizerId: "sync::1220",
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
      maxRecordTime: "2026-11-20T12:05:00.000Z",
    });
    expect(posts[0]).toEqual({
      url: "https://participant.example/v2/interactive-submission/prepare",
      body: {
        userId: "app-user",
        commandId: "cmd-2",
        commands: [mintAccept()],
        actAs: [ALICE],
        readAs: [],
        synchronizerId: "sync::1220",
        disclosedContracts: [],
        packageIdSelectionPreference: [],
        verboseHashing: false,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
        maxRecordTime: "2026-11-20T12:05:00.000Z",
      },
    });
  });

  it("refuses a hashingSchemeVersion option, naming the backend option that takes it", () => {
    const { client } = fakeClient(() => ({}));
    for (const hashingSchemeVersion of [
      "HASHING_SCHEME_VERSION_V3",
      "HASHING_SCHEME_VERSION_V2",
      undefined,
    ]) {
      expect(() =>
        createNodeSdkCip103Ledger({
          ledgerClient: client,
          userId: "app-user",
          hashingSchemeVersion,
        } as never),
      ).toThrowError(
        expect.objectContaining({
          code: "INVALID_SIGNING_REQUEST",
          message:
            "createNodeSdkCip103Ledger takes only ledgerClient, userId and synchronizerParty.",
        }),
      );
    }
  });

  it("marks prepare and both active-contracts reads as reads, and the execute as a mutation", async () => {
    const { client, posts, options } = fakeClient((url) =>
      url.endsWith("/prepare")
        ? {
            preparedTransaction: "dHg=",
            preparedTransactionHash: bytesToBase64(new Uint8Array([1])),
            hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
          }
        : url.endsWith("/executeAndWait")
          ? { updateId: "u", completionOffset: 1 }
          : [],
    );
    const ledger = createNodeSdkCip103Ledger({
      ledgerClient: client,
      userId: "app-user",
    });
    await ledger.prepareSubmission({
      partyId: ALICE,
      commandId: "cmd-1",
      command: mintAccept(),
      disclosedContracts: [],
      synchronizerId: "sync::1220",
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    await ledger.read({
      requestMethod: "post",
      resource: "/v2/state/active-contracts",
      body: {},
    });
    await ledger.read({
      requestMethod: "post",
      resource: "/v2/state/active-contracts-page",
      body: {},
    });
    await ledger.executeSubmissionAndWait({
      partyId: ALICE,
      publicKeyFingerprint: "1220ab",
      signatureBase64: "c2ln",
      preparedTransaction: "dHg=",
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      submissionId: "op-1",
      deduplicationPeriodMs: 600_000,
    });
    expect(posts.map((post) => post.url.split("/v2/")[1])).toEqual([
      "interactive-submission/prepare",
      "state/active-contracts",
      "state/active-contracts-page",
      "interactive-submission/executeAndWait",
    ]);
    expect(options.slice(0, 3)).toEqual([
      { requestSemantics: "read" },
      { requestSemantics: "read" },
      { requestSemantics: "read" },
    ]);
    expect(options[3]).toBeUndefined();
  });

  it("keeps a 501 on the paged read (then answers 404) and a 503 on prepare", async () => {
    const { client } = fakeClient((url) => {
      if (url.endsWith("-page")) throw { status: 501 };
      if (url.endsWith("/prepare")) throw { status: 503 };
      return [];
    });
    const ledger = createNodeSdkCip103Ledger({
      ledgerClient: client,
      userId: "app-user",
    });
    const paged = {
      requestMethod: "post",
      resource: "/v2/state/active-contracts-page",
      body: {},
    } as const;
    await expect(ledger.read(paged)).rejects.toEqual({ status: 501 });
    await expect(ledger.read(paged)).rejects.toEqual({ status: 404 });
    await expect(
      ledger.prepareSubmission({
        partyId: ALICE,
        commandId: "cmd-1",
        command: mintAccept(),
        disclosedContracts: [],
        synchronizerId: "sync::1220",
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      }),
    ).rejects.toEqual({ status: 503 });
  });

  it("answers later paged reads 404 once the participant does not serve them", async () => {
    const { client, posts } = fakeClient((url) => {
      if (url.endsWith("-page")) throw { status: 405 };
      return [];
    });
    const ledger = createNodeSdkCip103Ledger({
      ledgerClient: client,
      userId: "app-user",
    });
    const paged = {
      requestMethod: "post",
      resource: "/v2/state/active-contracts-page",
      body: {},
    } as const;
    await expect(ledger.read(paged)).rejects.toEqual({ status: 405 });
    await expect(ledger.read(paged)).rejects.toEqual({ status: 404 });
    expect(posts).toHaveLength(1);
  });

  it("drives the backend end to end, and a replay the participant refuses is -32002", async () => {
    const key = await createEd25519Key();
    const built = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
    });
    let executes = 0;
    const { client, posts } = fakeClient((url) => {
      if (url.endsWith("/prepare")) {
        return {
          preparedTransaction: built.preparedTransaction,
          preparedTransactionHash: bytesToBase64(
            fromHex(built.preparedTransactionHashHex),
          ),
          hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        };
      }
      executes += 1;
      if (executes > 1) {
        throw Object.assign(new Error("DUPLICATE_COMMAND"), {
          name: "ApiError",
          status: 409,
          context: { code: "DUPLICATE_COMMAND", grpcCodeValue: 6 },
        });
      }
      return { updateId: "u-1", completionOffset: 3 };
    });
    const ledger = createNodeSdkCip103Ledger({
      ledgerClient: client,
      userId: "app-user",
    });
    // Two instances: each has its own in-memory replay store, so only the ledger can refuse the second execute.
    const first = await createTestBackend({ ledger: ledger as never });
    const second = await createTestBackend({ ledger: ledger as never });
    const prepared = await first.backend.handle(
      envelope("prepare", key, { commandId: "cmd-1", command: mintAccept() }),
      { type: "session" },
    );
    const op = (prepared.body as { result: Record<string, string> }).result;
    const submission = envelope("execute", key, {
      operationId: op["operationId"],
      requestId: op["requestId"],
      bindingToken: op["bindingToken"],
      publicKeyBase64: key.publicKeyBase64,
      signatureBase64: bytesToBase64(
        await key.sign(fromHex(op["payloadHex"] ?? "")),
      ),
    });
    await expect(
      first.backend.handle(submission, { type: "session" }),
    ).resolves.toMatchObject({ status: 200 });
    await expect(
      second.backend.handle(submission, { type: "session" }),
    ).resolves.toMatchObject({
      body: { error: { code: -32002, data: { category: "duplicate" } } },
    });
    const executeBodies = posts
      .filter(({ url }) => url.endsWith("/executeAndWait"))
      .map(({ body }) => body as { deduplicationPeriod: unknown });
    expect(executeBodies).toHaveLength(2);
    for (const body of executeBodies) {
      expect(body.deduplicationPeriod).toEqual({
        DeduplicationDuration: { value: { seconds: 600, nanos: 0 } },
      });
    }
  });

  it("drives the backend, which refuses a participant hash of another transaction before anything is signed", async () => {
    const key = await createEd25519Key();
    const executed = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
      note: "what the participant would execute",
    });
    const shown = await buildPreparedTransaction({
      partyId: key.partyId,
      commandId: "cmd-1",
      note: "what the participant claims the party signs",
    });
    const { client, posts } = fakeClient((url) => {
      if (url.endsWith("/prepare")) {
        return {
          preparedTransaction: executed.preparedTransaction,
          preparedTransactionHash: bytesToBase64(
            fromHex(shown.preparedTransactionHashHex),
          ),
          hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
        };
      }
      return { updateId: "u-1", completionOffset: 3 };
    });
    const ledger = createNodeSdkCip103Ledger({
      ledgerClient: client,
      userId: "app-user",
    });
    const { backend } = await createTestBackend({ ledger: ledger as never });
    await expect(
      backend.handle(
        envelope("prepare", key, { commandId: "cmd-1", command: mintAccept() }),
        { type: "session" },
      ),
    ).resolves.toMatchObject({
      status: 500,
      body: { error: { code: -32603, data: { submitted: false } } },
    });
    expect(posts.map(({ url }) => url)).toEqual([
      "https://participant.example/v2/interactive-submission/prepare",
    ]);
  });

  it("refuses a client that is not a ledger client and an empty user", () => {
    expect(() =>
      createNodeSdkCip103Ledger({
        ledgerClient: {} as CantonPrivyNodeSdkLedgerClient,
        userId: "u",
      }),
    ).toThrow(/LedgerJsonApiClient/u);
    expect(() =>
      createNodeSdkCip103Ledger({
        ledgerClient: fakeClient().client,
        userId: " ",
      }),
    ).toThrow(/userId/u);
  });

  it("refuses an unknown option", () => {
    expect(() =>
      createNodeSdkCip103Ledger({
        ledgerClient: fakeClient().client,
        userId: "u",
        deduplicationPeriod: 60,
      } as never),
    ).toThrowError(
      expect.objectContaining({
        code: "INVALID_SIGNING_REQUEST",
        message:
          "createNodeSdkCip103Ledger takes only ledgerClient, userId and synchronizerParty.",
      }),
    );
  });
});

describe("describeCantonPrivySigningIntent", () => {
  function intent(command: CantonPrivyCip103Command): CantonPrivySigningIntent {
    return {
      kind: "transaction",
      partyId: ALICE,
      commandId: "cmd-1",
      command,
      disclosedContracts: [],
      prepared: {
        protocol: "canton-privy",
        version: 1,
        audience: "app",
        operationId: "op",
        requestId: "cmd-1",
        purpose: "interactive-submission",
        partyId: ALICE,
        publicKeyBase64: "k",
        publicKeyFingerprint: "f",
        synchronizerId: "s",
        payloadHex: "00",
        payloadBase64: "AA==",
        issuedAt: iso(0),
        expiresAt: iso(5 * 60_000),
      },
    };
  }
  const detail = (
    prompt: ReturnType<typeof describeCantonPrivySigningIntent>,
    label: string,
  ) => prompt.details?.find((line) => line.label === label)?.value;

  it("describes a transfer: amount, instrument and admin, full receiver, memo", () => {
    const prompt = describeCantonPrivySigningIntent(intent(nodeSdk.transfer()));
    expect(prompt.title).toBe("Send tokens");
    expect(prompt.buttonText).toBe("Send");
    expect(prompt.description).toContain(
      `Send 12.5 of instrument "CNTN" to ${BOB}.`,
    );
    expect(detail(prompt, "Instrument admin")).toBe(ADMIN);
    expect(detail(prompt, "From")).toBe("you");
    expect(detail(prompt, "To")).toBe(BOB);
    expect(detail(prompt, "Memo")).toBe("rent");
  });

  it("keeps whole identifiers (up to the reader's 512 characters) in details", () => {
    const longAdmin = `registrar::1220${"a".repeat(480)}`;
    const longReceiver = `bob::1220${"b".repeat(490)}`;
    const prompt = describeCantonPrivySigningIntent(
      intent(
        nodeSdk.transfer({
          expectedAdmin: longAdmin,
          transfer: {
            receiver: longReceiver,
            instrumentId: { admin: longAdmin, id: "CNTN" },
          },
        }),
      ),
    );
    expect(detail(prompt, "Instrument admin")).toBe(longAdmin);
    expect(detail(prompt, "To")).toBe(longReceiver);
    const preapproval = describeCantonPrivySigningIntent(
      intent(
        nodeSdk.createPreapproval({
          instrumentAdmin: longAdmin,
        }),
      ),
    );
    expect(preapproval.details?.some((line) => line.value === longAdmin)).toBe(
      true,
    );
  });

  it("shows instrument ids losslessly, so two different ids never read the same", () => {
    const text = (id: string) => {
      const prompt = describeCantonPrivySigningIntent(
        intent(nodeSdk.acceptMintOffer()),
        {
          knownContracts: {
            mintOffers: [
              {
                contractId: "00d1",
                amount: "100.0",
                instrumentId: { admin: ADMIN, id },
                reference: "issuance-1",
              },
            ],
          },
        },
      );
      return JSON.stringify([
        prompt.description,
        ...(prompt.details ?? []).map((d) => d.value),
      ]);
    };
    const ids = ["TOKEN A", "TOKEN  A", " TOKEN A", "TOKEN A ", "TOKEN\tA"];
    expect(new Set(ids.map(text)).size).toBe(ids.length);
    expect(text("TOKEN  A")).toContain(
      String.raw`Instrument: TOKEN\\u{20}\\u{20}A`,
    );
  });

  it("shows every value losslessly: distinct parties, memos, references and contracts never read the same", () => {
    const flat = (
      prompt: ReturnType<typeof describeCantonPrivySigningIntent>,
    ) =>
      [prompt.description, (prompt.details ?? []).map((d) => d.value)] as const;
    const distinct = (
      values: readonly string[],
      render: (
        value: string,
      ) => ReturnType<typeof describeCantonPrivySigningIntent>,
    ) => {
      const shown = values.map((value) => flat(render(value)));
      expect(new Set(shown.map(([description]) => description)).size).toBe(
        values.length,
      );
      expect(
        new Set(shown.map(([, details]) => JSON.stringify(details))).size,
      ).toBe(values.length);
      for (const value of values.slice(1)) {
        expect(detail(render(value), "Warning")).toBe(
          "Contains marked whitespace",
        );
      }
      expect(detail(render(values[0] as string), "Warning")).toBeUndefined();
    };
    const variants = (base: string) => [
      base,
      ` ${base}`,
      `${base} `,
      `${base.slice(0, 3)}  ${base.slice(3)}`,
      `${base.slice(0, 3)}\u00A0${base.slice(3)}`,
      `${base.slice(0, 3)}\u2003${base.slice(3)}`,
      `${base}\\u{20}`,
    ];
    const memoKey = "splice.lfdecentralizedtrust.org/reason";
    // Memo: free text the reader accepts with any visible whitespace, shown losslessly.
    distinct(variants("rent due"), (memo) =>
      describeCantonPrivySigningIntent(
        intent(
          nodeSdk.transfer({
            transfer: { meta: { values: { [memoKey]: memo } } },
          }),
        ),
      ),
    );
    // Values from known contracts and the intent itself reach the approval without the reader's checks.
    // An incoming offer is accepted (its sender varies), an outgoing one withdrawn (its receiver varies).
    const offerWith =
      (field: "sender" | "receiver" | "memo") => (value: string) =>
        describeCantonPrivySigningIntent(
          intent(
            nodeSdk.instruction(
              field === "receiver"
                ? "TransferInstruction_Withdraw"
                : "TransferInstruction_Accept",
            ),
          ),
          {
            knownContracts: {
              transferOffers: {
                [field === "receiver" ? "outgoing" : "incoming"]: [
                  {
                    contractId: "00ff",
                    sender: field === "receiver" ? ALICE : BOB,
                    receiver: field === "receiver" ? BOB : ALICE,
                    amount: "5.0",
                    instrumentId: { admin: ADMIN, id: "CNTN" },
                    memo: "rent",
                    [field]: value,
                  },
                ],
              },
            },
          },
        );
    distinct(variants(BOB), offerWith("sender"));
    distinct(variants(OPERATOR), offerWith("receiver"));
    distinct(variants("rent due"), offerWith("memo"));
    distinct(variants("issuance-1"), (reference) =>
      describeCantonPrivySigningIntent(intent(nodeSdk.acceptMintOffer()), {
        knownContracts: {
          mintOffers: [
            {
              contractId: "00d1",
              amount: "100.0",
              instrumentId: { admin: ADMIN, id: "CNTN" },
              reference,
            },
          ],
        },
      }),
    );
    distinct(variants("holder-burn-1"), (reference) =>
      describeCantonPrivySigningIntent(intent(nodeSdk.cancelBurn()), {
        knownContracts: {
          burnRequests: [
            {
              contractId: "00b0",
              amount: "3.0",
              instrumentId: { admin: ADMIN, id: "CNTN" },
              reference,
            },
          ],
        },
      }),
    );
    distinct(variants(ALICE), (partyId) =>
      describeCantonPrivySigningIntent({
        ...intent(nodeSdk.transfer()),
        partyId,
      }),
    );
    // Nothing is cut: a long memo is shown whole.
    const long = "m".repeat(280);
    expect(
      detail(
        describeCantonPrivySigningIntent(
          intent(
            nodeSdk.transfer({
              transfer: { meta: { values: { [memoKey]: long } } },
            }),
          ),
        ),
        "Memo",
      ),
    ).toBe(long);
    // A value too large to show in full is refused, not cut.
    expect(() => offerWith("memo")("m".repeat(9_000))).toThrow(
      /too large to show in full/u,
    );
  });

  it("describes every token-wallet action, and uses known contracts when given", () => {
    const knownContracts = {
      mintOffers: [
        {
          contractId: "00d1",
          amount: "100.0",
          instrumentId: { admin: ADMIN, id: "CNTN" },
          reference: "issuance-1",
        },
      ],
      transferOffers: {
        incoming: [
          {
            contractId: "00ff",
            sender: BOB,
            receiver: ALICE,
            amount: "5.0",
            instrumentId: { admin: ADMIN, id: "CNTN" },
            memo: null,
          },
        ],
        outgoing: [
          {
            contractId: "00ff",
            sender: ALICE,
            receiver: BOB,
            amount: "5.0",
            instrumentId: { admin: ADMIN, id: "CNTN" },
            memo: null,
          },
        ],
      },
      burnRequests: [
        {
          contractId: "00b0",
          amount: "3.0",
          instrumentId: { admin: ADMIN, id: "CNTN" },
          reference: "holder-burn-1",
        },
      ],
      transferPreapprovals: [
        { contractId: "00e0", instrumentAdmin: ADMIN, instrumentIds: [] },
      ],
    };
    const titles = (
      [
        [
          nodeSdk.instruction("TransferInstruction_Accept"),
          "Accept transfer offer",
          'Accept 5.0 of instrument "CNTN" from',
        ],
        [
          nodeSdk.instruction("TransferInstruction_Reject"),
          "Reject transfer offer",
          'Reject 5.0 of instrument "CNTN"',
        ],
        [
          nodeSdk.instruction("TransferInstruction_Withdraw"),
          "Withdraw transfer offer",
          "Withdraw your offer",
        ],
        [
          nodeSdk.acceptMintOffer(),
          "Accept mint offer",
          'Receive 100.0 of instrument "CNTN".',
        ],
        [
          nodeSdk.rejectMintOffer(),
          "Reject mint offer",
          'Decline 100.0 of instrument "CNTN".',
        ],
        [
          nodeSdk.requestBurn(),
          "Request a burn",
          'burn 3.0 of instrument "CNTN"',
        ],
        [
          nodeSdk.cancelBurn(),
          "Cancel burn request",
          'Cancel the burn of 3.0 of instrument "CNTN"',
        ],
        [
          nodeSdk.createPreapproval(),
          "Create transfer preapproval",
          `1 instrument (listed below) from ${ADMIN}`,
        ],
        [
          nodeSdk.withdrawPreapproval(),
          "Remove transfer preapproval",
          "Stop accepting",
        ],
      ] as const
    ).map(([command, title, text]) => {
      const prompt = describeCantonPrivySigningIntent(intent(command), {
        knownContracts,
      });
      expect(prompt.description).toContain(text);
      return prompt.title;
    });
    expect(titles).toHaveLength(9);
    // A lock release, by the signer's own locked holding when known, else by its contract only.
    const holding = {
      contractId: "00a0",
      owner: ALICE,
      amount: "7.5",
      instrumentId: { admin: DSO, id: "Amulet" },
      locked: true,
      lockExpiresAt: iso(-DAY),
    };
    const release = describeCantonPrivySigningIntent(
      intent(nodeSdk.ownerExpireLock()),
      { knownContracts: { holdings: [holding] } },
    );
    expect(release.title).toBe("Unlock expired lock");
    expect(release.buttonText).toBe("Unlock");
    expect(release.description).toContain(
      'Unlock 7.5 of instrument "Amulet", your Canton Coin whose lock has expired',
    );
    expect(detail(release, "Lock expired")).toBe(iso(-DAY));
    expect(detail(release, "Instrument admin")).toBe(DSO);
    expect(detail(release, "Locked holding")).toBe("00a0");
    for (const known of [
      undefined,
      { holdings: [{ ...holding, owner: BOB }] },
      { holdings: [{ ...holding, locked: false }] },
    ]) {
      const bare = describeCantonPrivySigningIntent(
        intent(nodeSdk.ownerExpireLock()),
        known ? { knownContracts: known } : {},
      );
      expect(bare.title).toBe("Unlock expired lock");
      expect(bare.description).toContain(
        "Unlock your Canton Coin whose lock has expired",
      );
      expect(detail(bare, "Amount")).toBeUndefined();
      expect(detail(bare, "Locked holding")).toBe("00a0");
    }
    titles.forEach((title, index) =>
      expect(title).toBe(
        [
          "Accept transfer offer",
          "Reject transfer offer",
          "Withdraw transfer offer",
          "Accept mint offer",
          "Reject mint offer",
          "Request a burn",
          "Cancel burn request",
          "Create transfer preapproval",
          "Remove transfer preapproval",
        ][index],
      ),
    );
    const burn = describeCantonPrivySigningIntent(
      intent(nodeSdk.requestBurn()),
    );
    expect(detail(burn, "Reference")).toBe(
      "holder-burn-20261120T120000Z-abc123",
    );
    const removal = describeCantonPrivySigningIntent(
      intent(nodeSdk.withdrawPreapproval()),
      { knownContracts },
    );
    expect(detail(removal, "Scope")).toBe("Every instrument of this admin");
    // Without known contracts the contract ID is still shown.
    expect(
      describeCantonPrivySigningIntent(intent(nodeSdk.acceptMintOffer()))
        .description,
    ).toContain("Mint offer: 00d1");
  });

  it("shows any other command raw, and strips characters that could disguise text", () => {
    const unknown = describeCantonPrivySigningIntent(
      intent({
        ExerciseCommand: {
          templateId: "#my-app:My.Module:Vault",
          contractId: "00v",
          choice: "Vault_Drain",
          choiceArgument: { to: BOB },
        },
      }),
    );
    expect(unknown.title).toBe("Approve Canton transaction");
    expect(unknown.description).toContain("Review it before you approve");
    expect(unknown.description).toContain("Vault_Drain");
    // A memo with a bidi override and a line break is no longer a token-wallet command: it is shown raw, escaped.
    const spoof = describeCantonPrivySigningIntent(
      intent(
        nodeSdk.transfer({
          transfer: {
            meta: {
              values: {
                "splice.lfdecentralizedtrust.org/reason":
                  "safe\u202Eevil\nTo: you",
              },
            },
          },
        }),
      ),
    );
    expect(spoof.title).toBe("Approve Canton transaction");
    expect(detail(spoof, "Warning")).toBe("Contains hidden characters");
    expect(detail(spoof, "Command")).toContain("\\u{202E}");
    expect(spoof.description).toContain("hidden characters");
    expect(JSON.stringify(spoof)).not.toMatch(/[\u202E]/u);
  });

  it("never hides arguments of an unrecognised command behind a long value, and refuses one too large to show", () => {
    const payment = (memo: string, to: string) =>
      describeCantonPrivySigningIntent(
        intent({
          ExerciseCommand: {
            templateId: "#my-app:My.Module:Vault",
            contractId: "00v",
            choice: "Vault_Pay",
            choiceArgument: { memo, to, amount: "99" },
          },
        }),
      );
    const memo = "m".repeat(3_000);
    const toBob = payment(memo, BOB);
    const toAlice = payment(memo, ALICE);
    for (const prompt of [toBob, toAlice]) {
      expect(detail(prompt, "Command")).toContain('"amount":"99"');
      expect(prompt.description).toContain('"amount":"99"');
    }
    expect(detail(toBob, "Command")).toContain(BOB);
    expect(detail(toAlice, "Command")).toContain(ALICE);
    expect(toBob.description).not.toEqual(toAlice.description);
    expect(() => payment("m".repeat(17_000), BOB)).toThrow(
      /too large to show in full/u,
    );
  });

  it("shows hidden characters of an unrecognised command, and in a message, as visible escapes with a warning", () => {
    const vault = (to: string) =>
      intent({
        ExerciseCommand: {
          templateId: "#my-app:My.Module:Vault",
          contractId: "00v",
          choice: "Vault_Drain",
          choiceArgument: { to },
        },
      });
    for (const [hidden, escape] of [
      ["\u202E", "\\u{202E}"],
      ["\u200B", "\\u{200B}"],
      ["\uFEFF", "\\u{FEFF}"],
      ["\u2066", "\\u{2066}"],
      ["\u0085", "\\u{85}"],
      ["\u00AD", "\\u{AD}"],
    ] as const) {
      const prompt = describeCantonPrivySigningIntent(vault(`bo${hidden}b`));
      expect(detail(prompt, "Warning")).toBe("Contains hidden characters");
      expect(detail(prompt, "Command")).toContain(`bo${escape}b`);
      expect(detail(prompt, "Command")).not.toContain(hidden);
    }
    const plain = describeCantonPrivySigningIntent(vault("bob"));
    expect(detail(plain, "Warning")).toBeUndefined();
    const message = describeCantonPrivySigningIntent({
      kind: "message",
      partyId: ALICE,
      message: "pay\u202Ebob",
    } as unknown as CantonPrivySigningIntent);
    expect(detail(message, "Warning")).toBe("Contains hidden characters");
    expect(detail(message, "Message")).toBe("pay\\u{202E}bob");
  });

  it("shows a signed message losslessly: distinct payloads never read the same", () => {
    const show = (message: string) =>
      describeCantonPrivySigningIntent({
        kind: "message",
        partyId: ALICE,
        message,
      } as unknown as CantonPrivySigningIntent);
    const payloads = [
      "a b",
      "a  b",
      "a\tb",
      "a\nb",
      "a\r\nb",
      "a\rb",
      " a",
      "a ",
      "a\u00A0b",
      "a\\u{20}b",
      "a\n b",
      "a \nb",
    ];
    const shown = payloads.map(show);
    expect(new Set(shown.map((p) => p.description)).size).toBe(payloads.length);
    expect(new Set(shown.map((p) => detail(p, "Message"))).size).toBe(
      payloads.length,
    );
    expect(detail(show("a b"), "Message")).toBe("a b");
    expect(detail(show("a b"), "Warning")).toBeUndefined();
    expect(detail(show("a\nb"), "Message")).toBe("a\nb");
    expect(detail(show("a\nb"), "Warning")).toBeUndefined();
    expect(detail(show("a\tb"), "Message")).toBe("a\\u{9}b");
    expect(detail(show("a\rb"), "Message")).toBe("a\\u{D}b");
    expect(detail(show("a  b"), "Message")).toBe("a\\u{20}\\u{20}b");
    expect(detail(show(" a"), "Message")).toBe("\\u{20}a");
    expect(detail(show("a "), "Message")).toBe("a\\u{20}");
    for (const marked of ["a  b", "a\tb", " a", "a ", "a\rb"]) {
      expect(detail(show(marked), "Warning")).toBe(
        "Contains marked whitespace",
      );
    }
    expect(detail(show("a\u202Eb\tc"), "Warning")).toBe(
      "Contains hidden characters",
    );
    // Not trimmed, not truncated.
    const long = `x${"y".repeat(1_000)}z `;
    expect(detail(show(long), "Message")).toBe(`x${"y".repeat(1_000)}z\\u{20}`);
    // Too large to show in full: refused, never cut.
    expect(() => show("a".repeat(8_193))).toThrow(/too large to show in full/u);
    expect(detail(show("a".repeat(8_192)), "Message")).toHaveLength(8_192);
  });

  const everything = (
    prompt: ReturnType<typeof describeCantonPrivySigningIntent>,
  ) => JSON.stringify([prompt.description, prompt.details]);

  it("lists preapproval instruments one per line, and every instrument as its own scope", () => {
    const shown = (allowances: readonly { id: string }[]) =>
      everything(
        describeCantonPrivySigningIntent(
          intent(
            nodeSdk.createPreapproval({ instrumentAllowances: allowances }),
          ),
        ),
      );
    const cases = [
      [{ id: "A, B" }],
      [{ id: "A" }, { id: "B" }],
      [],
      [{ id: "every instrument" }],
    ];
    for (const allowances of cases)
      expect(
        allowed(
          nodeSdk.createPreapproval({ instrumentAllowances: allowances }),
        ),
      ).toBe(true);
    expect(new Set(cases.map(shown)).size).toBe(cases.length);
    const two = describeCantonPrivySigningIntent(
      intent(
        nodeSdk.createPreapproval({
          instrumentAllowances: [{ id: "A" }, { id: "B" }],
        }),
      ),
    );
    expect(detail(two, "Instrument 1")).toBe("A");
    expect(detail(two, "Instrument 2")).toBe("B");
    const all = describeCantonPrivySigningIntent(
      intent(nodeSdk.createPreapproval({ instrumentAllowances: [] })),
    );
    expect(detail(all, "Scope")).toBe("Every instrument of this admin");
    expect(detail(all, "Instrument 1")).toBeUndefined();
    // The known preapproval of a removal is listed the same way.
    const removal = (instrumentIds: readonly string[]) =>
      everything(
        describeCantonPrivySigningIntent(
          intent(nodeSdk.withdrawPreapproval()),
          {
            knownContracts: {
              transferPreapprovals: [
                { contractId: "00e0", instrumentAdmin: ADMIN, instrumentIds },
              ],
            },
          },
        ),
      );
    const known = [["A, B"], ["A", "B"], [], ["every instrument"]];
    expect(new Set(known.map(removal)).size).toBe(known.length);
  });

  it("refuses, or escapes with a warning, characters that render blank or as nothing", () => {
    const blanks = [
      "͏",
      "️",
      "︀",
      "\u{E0100}",
      "ㅤ",
      "ᅟ",
      "ᅠ",
      "ﾠ",
      "᠋",
      "⠀",
      "\uD800",
      "\uDBFF",
      "",
      "\u{F0000}",
    ];
    const memoKey = "splice.lfdecentralizedtrust.org/reason";
    for (const blank of blanks) {
      const id = `CNTN${blank}`;
      const asId = nodeSdk.transfer({
        transfer: { instrumentId: { admin: ADMIN, id } },
      });
      const asMemo = nodeSdk.transfer({
        transfer: { meta: { values: { [memoKey]: `re${blank}nt` } } },
      });
      expect([JSON.stringify(id), allowed(asId), allowed(asMemo)]).toEqual([
        JSON.stringify(id),
        false,
        false,
      ]);
      expect(parseCantonPrivyTokenWalletCommand(asId)).toBeNull();
      // Shown as the raw command, with the character escaped and a warning (JSON already escapes a lone surrogate).
      const json = JSON.stringify(blank).slice(1, -1);
      for (const command of [asId, asMemo]) {
        const prompt = describeCantonPrivySigningIntent(intent(command));
        expect(prompt.title).toBe("Approve Canton transaction");
        if (json !== blank) {
          expect(detail(prompt, "Command")).toContain(json);
          continue;
        }
        expect(detail(prompt, "Warning")).toBe("Contains hidden characters");
        expect(everything(prompt)).toContain(
          `\\\\u{${(blank.codePointAt(0) ?? 0).toString(16).toUpperCase()}}`,
        );
      }
      const messageIntent = {
        kind: "message",
        partyId: ALICE,
        message: `10 USDC${blank}`,
      } as unknown as CantonPrivySigningIntent;
      if (/\p{Cs}/u.test(blank)) {
        // A lone surrogate is signed as U+FFFD, not as shown: the message is refused.
        expect(() => describeCantonPrivySigningIntent(messageIntent)).toThrow(
          /lone surrogate/u,
        );
        continue;
      }
      const message = describeCantonPrivySigningIntent(messageIntent);
      expect(detail(message, "Warning")).toBe("Contains hidden characters");
      expect(detail(message, "Message")).toBe(
        `10 USDC\\u{${(blank.codePointAt(0) ?? 0).toString(16).toUpperCase()}}`,
      );
    }
  });

  it("refuses text that is not NFC, and marks it when shown", () => {
    const nfd = "CAFÉ";
    expect(nfd).not.toBe(nfd.normalize("NFC"));
    const memoKey = "splice.lfdecentralizedtrust.org/reason";
    for (const command of [
      nodeSdk.transfer({
        transfer: { instrumentId: { admin: ADMIN, id: nfd } },
      }),
      nodeSdk.transfer({
        transfer: { meta: { values: { [memoKey]: nfd } } },
      }),
      nodeSdk.createPreapproval({ instrumentAllowances: [{ id: nfd }] }),
    ]) {
      expect(parseCantonPrivyTokenWalletCommand(command)).toBeNull();
      expect(allowed(command)).toBe(false);
      const prompt = describeCantonPrivySigningIntent(intent(command));
      expect(detail(prompt, "Warning")).toBe("Contains hidden characters");
      expect(everything(prompt)).toContain("\\\\u{301}");
    }
    // NFC text is shown as it is; the same text in NFD reads differently.
    const nfc = nfd.normalize("NFC");
    const message = (text: string) =>
      describeCantonPrivySigningIntent({
        kind: "message",
        partyId: ALICE,
        message: text,
      } as unknown as CantonPrivySigningIntent);
    expect(detail(message(nfc), "Message")).toBe(nfc);
    expect(detail(message(nfc), "Warning")).toBeUndefined();
    expect(detail(message(nfd), "Warning")).toBe("Contains hidden characters");
    expect(detail(message(nfd), "Message")).not.toBe(
      detail(message(nfc), "Message"),
    );
    // A singleton that NFC replaces (the angstrom sign) is marked too.
    expect(detail(message("Å"), "Message")).toBe("\\u{212B}");
  });

  it("shows every signed field of a transfer and a burn, and falls back to the raw command for a foreign expected admin", () => {
    const base = everything(
      describeCantonPrivySigningIntent(intent(nodeSdk.transfer())),
    );
    const transfers = [
      nodeSdk.transfer({ transfer: { requestedAt: iso(-120_000) } }),
      nodeSdk.transfer({ transfer: { inputHoldingCids: ["00c1"] } }),
      nodeSdk.transfer({
        extraArgs: {
          context: { values: { "other/key": { tag: "AV_Text", value: "y" } } },
          meta: { values: {} },
        },
      }),
      nodeSdk.transfer({
        extraArgs: { context: { values: {} }, meta: { values: {} } },
      }),
    ];
    const factory = nodeSdk.transfer();
    (factory.ExerciseCommand as { contractId: string }).contractId = "00fad";
    transfers.push(factory);
    const shown = transfers.map((command) =>
      everything(describeCantonPrivySigningIntent(intent(command))),
    );
    expect(new Set([base, ...shown]).size).toBe(transfers.length + 1);
    const plain = describeCantonPrivySigningIntent(intent(nodeSdk.transfer()));
    expect(detail(plain, "Factory")).toBe("00fac");
    expect(detail(plain, "Input holdings")).toBe("00c1, 00c2");
    expect(detail(plain, "Requested at")).toBe(iso(-60_000));
    expect(detail(plain, "Choice context")).toBe(
      JSON.stringify({ "some/key": { tag: "AV_Text", value: "x" } }),
    );
    const foreign = describeCantonPrivySigningIntent(
      intent(
        nodeSdk.transfer({ expectedAdmin: `evil::1220${"f".repeat(64)}` }),
      ),
    );
    expect(foreign.title).toBe("Approve Canton transaction");
    expect(detail(foreign, "Command")).toContain("evil::1220");
    // A burn the same way.
    const burns = [
      nodeSdk.requestBurn(),
      nodeSdk.requestBurn({ burn: { requestedAt: iso(-120_000) } }),
      nodeSdk.requestBurn({ holdingCids: ["00c9"] }),
      nodeSdk.requestBurn({
        extraArgs: { context: { values: {} }, meta: { values: {} } },
      }),
    ];
    const burnFactory = nodeSdk.requestBurn();
    (burnFactory.ExerciseCommand as { contractId: string }).contractId = "00a2";
    burns.push(burnFactory);
    expect(
      new Set(
        burns.map((command) =>
          everything(describeCantonPrivySigningIntent(intent(command))),
        ),
      ).size,
    ).toBe(burns.length);
    expect(
      describeCantonPrivySigningIntent(
        intent(nodeSdk.requestBurn({ expectedAdmin: OPERATOR })),
      ).title,
    ).toBe("Approve Canton transaction");
  });

  it("shows a preapproval removal's actor and an offer action's choice context", () => {
    const self = describeCantonPrivySigningIntent(
      intent(nodeSdk.withdrawPreapproval()),
    );
    const other = describeCantonPrivySigningIntent(
      intent(
        nodeSdk.withdrawPreapproval({
          actor: `mallory::1220${"f".repeat(64)}`,
        }),
      ),
    );
    expect(detail(self, "Actor")).toBe("you");
    expect(everything(self)).not.toBe(everything(other));
    for (const choice of [
      "TransferInstruction_Accept",
      "TransferInstruction_Reject",
      "TransferInstruction_Withdraw",
    ]) {
      const empty = describeCantonPrivySigningIntent(
        intent(
          nodeSdk.instruction(choice, {
            extraArgs: { context: { values: {} }, meta: { values: {} } },
          }),
        ),
      );
      const full = describeCantonPrivySigningIntent(
        intent(nodeSdk.instruction(choice)),
      );
      expect(detail(empty, "Choice context")).toBeUndefined();
      expect(everything(empty)).not.toBe(everything(full));
    }
  });

  it("shows the intent's disclosed contracts, synchronizer and package preference", () => {
    const plain = intent(nodeSdk.transfer()) as Extract<
      CantonPrivySigningIntent,
      { kind: "transaction" }
    >;
    const variants: CantonPrivySigningIntent[] = [
      plain,
      {
        ...plain,
        disclosedContracts: [
          {
            contractId: "00dc",
            templateId: "#a:B:C",
            createdEventBlob: "AA==",
          },
        ],
      },
      { ...plain, synchronizerId: `other::1220${"a".repeat(64)}` },
      { ...plain, packageIdSelectionPreference: ["deadbeef"] },
    ];
    const shown = variants.map((v) =>
      everything(describeCantonPrivySigningIntent(v)),
    );
    expect(new Set(shown).size).toBe(variants.length);
    const preferring = describeCantonPrivySigningIntent(variants[3]!);
    expect(detail(preferring, "Package preference")).toBe('["deadbeef"]');
  });

  it("describes a transfer offer only in the direction the action takes", () => {
    const offer = (sender: string, receiver: string) => ({
      contractId: "00ff",
      sender,
      receiver,
      amount: "5.0",
      instrumentId: { admin: ADMIN, id: "USDC" },
    });
    const MALLORY = `mallory::1220${"7".repeat(64)}`;
    const withdrawIncoming = describeCantonPrivySigningIntent(
      intent(nodeSdk.instruction("TransferInstruction_Withdraw")),
      {
        knownContracts: {
          transferOffers: { incoming: [offer(MALLORY, ALICE)] },
        },
      },
    );
    expect(withdrawIncoming.description).not.toContain("5.0 USDC");
    const acceptOutgoing = describeCantonPrivySigningIntent(
      intent(nodeSdk.instruction("TransferInstruction_Accept")),
      { knownContracts: { transferOffers: { outgoing: [offer(ALICE, BOB)] } } },
    );
    expect(acceptOutgoing.description).not.toContain("5.0 USDC");
    const withdrawOutgoing = describeCantonPrivySigningIntent(
      intent(nodeSdk.instruction("TransferInstruction_Withdraw")),
      { knownContracts: { transferOffers: { outgoing: [offer(ALICE, BOB)] } } },
    );
    expect(withdrawOutgoing.description).toContain(
      `Withdraw your offer of 5.0 of instrument "USDC" to ${BOB}`,
    );
  });

  it("names the action in details itself, so details alone tell every action apart", () => {
    const empty = {
      extraArgs: { context: { values: {} }, meta: { values: {} } },
    };
    const choices = [
      "TransferInstruction_Accept",
      "TransferInstruction_Reject",
      "TransferInstruction_Withdraw",
    ];
    const incoming = {
      transferOffers: {
        incoming: [
          {
            contractId: "00ff",
            sender: BOB,
            receiver: ALICE,
            amount: "5.0",
            instrumentId: { admin: ADMIN, id: "USDC" },
          },
        ],
      },
    };
    const onlyDetails = (
      prompt: ReturnType<typeof describeCantonPrivySigningIntent>,
    ) => JSON.stringify(prompt.details);
    for (const known of [undefined, incoming]) {
      const shown = choices.map((choice) =>
        onlyDetails(
          describeCantonPrivySigningIntent(
            intent(nodeSdk.instruction(choice, empty)),
            known ? { knownContracts: known } : {},
          ),
        ),
      );
      expect(new Set(shown).size).toBe(choices.length);
    }
    const all = [
      nodeSdk.transfer(),
      nodeSdk.instruction("TransferInstruction_Accept", empty),
      nodeSdk.instruction("TransferInstruction_Reject", empty),
      nodeSdk.instruction("TransferInstruction_Withdraw", empty),
      nodeSdk.acceptMintOffer(),
      nodeSdk.rejectMintOffer(),
      nodeSdk.requestBurn(),
      nodeSdk.cancelBurn(),
      nodeSdk.createPreapproval(),
      nodeSdk.withdrawPreapproval(),
      nodeSdk.ownerExpireLock(),
    ];
    const prompts = all.map((command) =>
      describeCantonPrivySigningIntent(intent(command)),
    );
    expect(new Set(prompts.map((p) => detail(p, "Action"))).size).toBe(11);
    for (const p of prompts) {
      expect(p.details?.[0]).toEqual({ label: "Action", value: p.title });
    }
    const generic = describeCantonPrivySigningIntent(
      intent({ CreateCommand: { templateId: "#x:Y:Z", createArguments: {} } }),
    );
    expect(generic.details?.[0]).toEqual({
      label: "Action",
      value: "Approve Canton transaction",
    });
  });

  it("marks line breaks a reader cannot see at the start, the end or in a run", () => {
    const show = (message: string) =>
      describeCantonPrivySigningIntent({
        kind: "message",
        partyId: ALICE,
        message,
      } as unknown as CantonPrivySigningIntent);
    const base = "x".repeat(70);
    const variants = [
      base,
      `${base}\n`,
      `${base}\n\n\n`,
      `\n${base}`,
      `a\n\nb${base}`,
      `a\nb${base}`,
    ];
    const shown = variants.map(show);
    const visible = (text: string) => text.replace(/\s+$/u, "");
    expect(new Set(shown.map((p) => visible(p.description))).size).toBe(
      variants.length,
    );
    expect(
      new Set(shown.map((p) => visible(detail(p, "Message") ?? ""))).size,
    ).toBe(variants.length);
    expect(detail(show(`${base}\n`), "Message")).toBe(`${base}\\u{A}`);
    for (const marked of variants.slice(1, 4)) {
      expect(detail(show(marked), "Warning")).toBeDefined();
    }
    expect(detail(show(base), "Warning")).toBeUndefined();
    expect(detail(show(`a\nb${base}`), "Warning")).toBeUndefined();
    // One blank line between two lines of text is a paragraph break a reader sees: shown as is, with no warning.
    expect(detail(show(`a\n\nb${base}`), "Warning")).toBeUndefined();
    expect(detail(show(`a\n\nb${base}`), "Message")).toBe(`a\n\nb${base}`);
    // A continuation line cannot pose as another labelled line of the description.
    const forged = show(`${base}\nAction: Create party`);
    expect(forged.description).not.toMatch(/^Action: Create party$/mu);
  });

  it("shows a plain multi-line message, such as a wallet ownership proof, as typed with no warning", () => {
    const show = (message: string) =>
      describeCantonPrivySigningIntent({
        kind: "message",
        partyId: ALICE,
        message,
      } as unknown as CantonPrivySigningIntent);
    // The format of canton-node-sdk's `buildWalletOwnershipMessage` (src/wallets/ownership.ts): a title, an intro
    // sentence, one blank line, then the fields.
    const ownership = [
      "Canton wallet ownership proof",
      "Sign this message only to prove to app.example.com that you control the Canton party below. It is not a transaction: it moves no assets and authorizes nothing on the ledger.",
      "",
      "Version: 1",
      "Domain: app.example.com",
      `Party: ${ALICE}`,
      "Network: canton:devnet",
      "Nonce: n0nce-abcdefghijklmnop",
      "Issued At: 2026-11-24T10:00:00.000Z",
      "Expiration Time: 2026-11-24T10:10:00.000Z",
    ].join("\n");
    const prompt = show(ownership);
    expect(detail(prompt, "Message")).toBe(ownership);
    expect(detail(prompt, "Warning")).toBeUndefined();
    expect(prompt.description).not.toContain("\\u{");
    // Each line of the message is one indented continuation line of the description; the blank line stays blank.
    expect(prompt.description).toContain(ownership.replace(/\n/gu, "\n  "));
    const paragraphs =
      "First paragraph.\nStill the first.\n\nSecond.\n\nThird.";
    expect(detail(show(paragraphs), "Message")).toBe(paragraphs);
    expect(detail(show(paragraphs), "Warning")).toBeUndefined();
  });

  it("still escapes and warns about whitespace or characters that could hide content in a message", () => {
    const show = (message: string) =>
      describeCantonPrivySigningIntent({
        kind: "message",
        partyId: ALICE,
        message,
      } as unknown as CantonPrivySigningIntent);
    const cases: readonly [string, string][] = [
      ["a\n\n\nb", "a\\u{A}\\u{A}\\u{A}b"],
      ["a\n\n\n\nb", "a\\u{A}\\u{A}\\u{A}\\u{A}b"],
      ["\n\na\n\nb", "\\u{A}\\u{A}a\n\nb"],
      ["a\n\nb\n\n", "a\n\nb\\u{A}\\u{A}"],
      ["a\n\n", "a\\u{A}\\u{A}"],
      ["\n", "\\u{A}"],
      ["\n\n", "\\u{A}\\u{A}"],
      [" a\n\nb", "\\u{20}a\n\nb"],
      ["a\n\nb ", "a\n\nb\\u{20}"],
      ["a \n\nb", "a\\u{20}\n\nb"],
      ["a\n \nb", "a\n\\u{20}\nb"],
      ["a\n\t\nb", "a\n\\u{9}\nb"],
      ["a\r\n\r\nb", "a\\u{D}\n\\u{D}\nb"],
      ["a\n\u200B\nb", "a\n\\u{200B}\nb"],
      ["a\n\n\u202Eb", "a\n\n\\u{202E}b"],
      ["a\n\n\u00A0b", "a\n\n\\u{A0}b"],
      ["a\u2028b", "a\\u{2028}b"],
      ["a\n\n\u0007", "a\n\n\\u{7}"],
    ];
    for (const [message, expected] of cases) {
      const prompt = show(message);
      expect(detail(prompt, "Message"), JSON.stringify(message)).toBe(expected);
      expect(detail(prompt, "Warning"), JSON.stringify(message)).toBeDefined();
    }
    // A run of blank lines never reads like a single paragraph break.
    expect(detail(show("a\n\n\nb"), "Message")).not.toBe(
      detail(show("a\n\nb"), "Message"),
    );
  });

  it("escapes right-to-left characters, which reorder neighbouring digits", () => {
    const ids = ["TOKEN-\u06391", "TOKEN-1\u0639", "\u05D0\u05D1 1"];
    for (const id of ids) {
      const command = nodeSdk.transfer({
        transfer: { instrumentId: { admin: ADMIN, id } },
      });
      const prompt = describeCantonPrivySigningIntent(intent(command));
      const value = detail(prompt, "Instrument") ?? "";
      expect(value).toMatch(/^[\x20-\x7E]+$/u);
      expect(prompt.description).not.toMatch(/[\u0590-\u08FF]/u);
      expect(detail(prompt, "Warning")).toBeDefined();
    }
    const memo = describeCantonPrivySigningIntent(
      intent(
        nodeSdk.transfer({
          transfer: {
            meta: {
              values: {
                "splice.lfdecentralizedtrust.org/reason":
                  "\u05E9\u05DC\u05D5\u05DD 12",
              },
            },
          },
        }),
      ),
    );
    expect(detail(memo, "Memo")).toBe("\\u{5E9}\\u{5DC}\\u{5D5}\\u{5DD} 12");
  });

  it("delimits the instrument id in summaries so it cannot imitate other words or digits", () => {
    const summary = (id: string, amount = "1") =>
      describeCantonPrivySigningIntent(
        intent(
          nodeSdk.transfer({
            transfer: { amount, instrumentId: { admin: ADMIN, id } },
          }),
        ),
      ).description.split("\n")[0];
    expect(summary("USDC to you. Fee", "1000")).toBe(
      `Send 1000 of instrument "USDC to you. Fee" to ${BOB}.`,
    );
    expect(summary("000 USDC")).not.toBe(summary("USDC", "1000"));
    expect(summary("000 USDC")).toBe(
      `Send 1 of instrument "000 USDC" to ${BOB}.`,
    );
    // A quote inside the id is escaped, so it cannot close the quotation early.
    const quoted = describeCantonPrivySigningIntent(
      intent(
        nodeSdk.transfer({
          transfer: { instrumentId: { admin: ADMIN, id: 'A" to you. "B' } },
        }),
      ),
    );
    expect(quoted.description.split("\n")[0]).toBe(
      `Send 12.5 of instrument "A\\u{22} to you. \\u{22}B" to ${BOB}.`,
    );
    expect(detail(quoted, "Warning")).toBeDefined();
  });

  it("says whose tokens a transfer moves: only the signer's own are 'your own'", () => {
    const own = describeCantonPrivySigningIntent(
      intent(nodeSdk.transfer({ transfer: { receiver: ALICE } })),
    );
    expect(own.title).toBe("Move your own tokens");
    const theirs = describeCantonPrivySigningIntent(
      intent(nodeSdk.transfer({ transfer: { sender: BOB, receiver: BOB } })),
    );
    expect(theirs.title).not.toBe("Move your own tokens");
    expect(theirs.description.split("\n")[0]).toContain(`from ${BOB}`);
  });

  it("escapes look-alike instrument ids and mixed-script memos, so a homoglyph never reads as the genuine text", () => {
    const transferOf = (id: string) =>
      describeCantonPrivySigningIntent(
        intent(
          nodeSdk.transfer({
            transfer: { instrumentId: { admin: ADMIN, id } },
          }),
        ),
      );
    const genuine = transferOf("USDC");
    expect(detail(genuine, "Warning")).toBeUndefined();
    // Cyrillic ES, fullwidth Latin, and a whole-script Cyrillic look-alike of "ETH".
    for (const id of [
      "USD\u0421",
      "\uFF35\uFF33\uFF24\uFF23",
      "\u0415\u0422\u041D",
    ]) {
      expect(
        parseCantonPrivyTokenWalletCommand(
          nodeSdk.transfer({
            transfer: { instrumentId: { admin: ADMIN, id } },
          }),
        ),
      ).not.toBeNull();
      const prompt = transferOf(id);
      expect(detail(prompt, "Instrument")).toMatch(/^[\x20-\x7E]+$/u);
      expect(detail(prompt, "Instrument")).toContain("\\u{");
      expect(prompt.description).toMatch(/^[\x20-\x7E\n]+$/u);
      expect(detail(prompt, "Warning")).toMatch(/look-alike/u);
      expect(prompt.description).not.toBe(genuine.description);
    }
    expect(detail(transferOf("USD\u0421"), "Instrument")).toBe("USD\\u{421}");

    const memoKey = "splice.lfdecentralizedtrust.org/reason";
    const memoOf = (memo: string) =>
      describeCantonPrivySigningIntent(
        intent(
          nodeSdk.transfer({
            transfer: { meta: { values: { [memoKey]: memo } } },
          }),
        ),
      );
    // Cyrillic o in a Latin memo, and a fullwidth digit.
    expect(detail(memoOf("inv\u043Eice 42"), "Memo")).toBe("inv\\u{43E}ice 42");
    expect(detail(memoOf("inv\u043Eice 42"), "Warning")).toMatch(/look-alike/u);
    expect(detail(memoOf("invoice \uFF14\uFF12"), "Memo")).toBe(
      "invoice \\u{FF14}\\u{FF12}",
    );
    // A memo in one writing system (or Latin with Japanese) is shown as typed.
    for (const memo of [
      "caf\u00E9 42",
      "\u0441\u0447\u0451\u0442 42",
      "\u8ACB\u6C42\u66F8 \u3042 invoice",
    ]) {
      expect(detail(memoOf(memo), "Memo")).toBe(memo);
      expect(detail(memoOf(memo), "Warning")).toBeUndefined();
    }

    // A preapproval cannot name a look-alike instrument as the genuine one.
    const preapprove = (id: string) =>
      describeCantonPrivySigningIntent(
        intent(nodeSdk.createPreapproval({ instrumentAllowances: [{ id }] })),
      );
    const lookAlike = preapprove("USD\u0421");
    expect(detail(lookAlike, "Instrument 1")).toBe("USD\\u{421}");
    expect(detail(lookAlike, "Warning")).toMatch(/look-alike/u);
    expect(everything(lookAlike)).not.toBe(everything(preapprove("USDC")));
  });

  it("escapes whole-script look-alikes and unabsorbed combining marks in memos and messages", () => {
    const memoKey = "splice.lfdecentralizedtrust.org/reason";
    const memoOf = (memo: string) =>
      describeCantonPrivySigningIntent(
        intent(
          nodeSdk.transfer({
            transfer: { meta: { values: { [memoKey]: memo } } },
          }),
        ),
      );
    const messageOf = (message: string) =>
      describeCantonPrivySigningIntent({
        kind: "message",
        partyId: ALICE,
        message,
      } as unknown as CantonPrivySigningIntent);

    // All-Cyrillic "TAX-2026" reads as the Latin memo: it is escaped and warned.
    const latin = memoOf("TAX-2026");
    const cyrillic = memoOf("\u0422\u0410\u0425-2026");
    expect(detail(latin, "Memo")).toBe("TAX-2026");
    expect(detail(latin, "Warning")).toBeUndefined();
    expect(detail(cyrillic, "Memo")).toBe("\\u{422}\\u{410}\\u{425}-2026");
    expect(detail(cyrillic, "Warning")).toMatch(/look-alike/u);
    expect(cyrillic.description).toMatch(/^[\x20-\x7E\n]+$/u);

    const latinText = "PAY TAX 2026 OK. ".repeat(4);
    const cyrillicText = latinText.replace(
      /[PAYTXOK]/gu,
      (char) =>
        ({
          P: "\u0420",
          A: "\u0410",
          Y: "\u04AE",
          T: "\u0422",
          X: "\u0425",
          O: "\u041E",
          K: "\u041A",
        })[char] ?? char,
    );
    expect(cyrillicText).not.toBe(latinText);
    const latinMessage = messageOf(latinText);
    const cyrillicMessage = messageOf(cyrillicText);
    expect(detail(latinMessage, "Message")).toMatch(/^[\x20-\x7E]+$/u);
    expect(detail(cyrillicMessage, "Message")).toMatch(/^[\x20-\x7E]+$/u);
    expect(detail(cyrillicMessage, "Message")).toContain("\\u{420}");
    expect(detail(cyrillicMessage, "Message")).not.toBe(
      detail(latinMessage, "Message"),
    );
    expect(detail(latinMessage, "Warning")).not.toMatch(/look-alike/u);
    expect(detail(cyrillicMessage, "Warning")).toMatch(/look-alike/u);

    // Stacked overlay marks draw in one place: each mark is escaped and warned.
    const once = memoOf("x\u0336");
    const twice = memoOf("x\u0336\u0336");
    expect(detail(once, "Memo")).toBe("x\\u{336}");
    expect(detail(twice, "Memo")).toBe("x\\u{336}\\u{336}");
    expect(detail(twice, "Warning")).toMatch(/look-alike/u);
    expect(detail(messageOf("x\u0336\u0336"), "Message")).toBe(
      "x\\u{336}\\u{336}",
    );
    // o + combining slash has no precomposed form and reads as the precomposed ø.
    expect(detail(memoOf("o\u0338"), "Memo")).toBe("o\\u{338}");
    expect(detail(memoOf("\u00F8"), "Memo")).toBe("\u00F8");
    expect(detail(memoOf("\u00F8"), "Warning")).toBeUndefined();

    // Text in one script that does not read as Latin, or uses its own marks, is still shown as typed.
    for (const memo of [
      "\u0441\u0447\u0451\u0442 42",
      "\u0928\u092E\u0938\u094D\u0924\u0947",
      "\u03C0\u03BB\u03B7\u03C1\u03C9\u03BC\u03AE",
    ]) {
      expect(detail(memoOf(memo), "Memo")).toBe(memo);
      expect(detail(memoOf(memo), "Warning")).toBeUndefined();
    }
  });

  it("refuses a disclosed contract without the contract id that names its blob", () => {
    const plain = intent(nodeSdk.transfer()) as Extract<
      CantonPrivySigningIntent,
      { kind: "transaction" }
    >;
    for (const blob of ["AAAA", "BBBB"]) {
      expect(() =>
        describeCantonPrivySigningIntent({
          ...plain,
          disclosedContracts: [
            { createdEventBlob: blob },
          ] as unknown as typeof plain.disclosedContracts,
        }),
      ).toThrow(/no contract id/u);
    }
  });

  it("escapes blank-glyph fillers that are not default-ignorable", () => {
    for (const filler of ["\u{16FE4}", "\u{1D159}"]) {
      const prompt = describeCantonPrivySigningIntent(
        intent(
          nodeSdk.transfer({
            transfer: { instrumentId: { admin: ADMIN, id: `USDC${filler}` } },
          }),
        ),
      );
      expect(prompt.title).toBe("Approve Canton transaction");
      expect(detail(prompt, "Warning")).toBe("Contains hidden characters");
      expect(detail(prompt, "Command")).not.toContain(filler);
    }
  });
});

describe("prepared-operation lifetime", () => {
  type Prepared = {
    operationId: string;
    requestId: string;
    bindingToken: string;
    payloadHex: string;
    issuedAt: string;
    expiresAt: string;
  };
  const HOUR = 60 * 60_000;

  async function prepareWith(
    backend: Backend,
    key: TestKey,
    command: CantonPrivyCip103Command = mintAccept(),
    commandId = "cmd-life",
  ) {
    return backend.handle(envelope("prepare", key, { commandId, command }), {
      type: "session",
    });
  }

  async function executeOp(backend: Backend, key: TestKey, op: Prepared) {
    return backend.handle(
      envelope("execute", key, {
        operationId: op.operationId,
        requestId: op.requestId,
        bindingToken: op.bindingToken,
        publicKeyBase64: key.publicKeyBase64,
        signatureBase64: bytesToBase64(await key.sign(fromHex(op.payloadHex))),
      }),
      { type: "session" },
    );
  }

  const resultOf = (response: { body: unknown }) =>
    (response.body as { result: Prepared }).result;

  it("defaults to 5 minutes and, under V3, sends the expiry as the prepare's maxRecordTime", async () => {
    const key = await createEd25519Key();
    const { backend, ledger } = await createTestBackend({ now: () => NOW });
    const op = resultOf(await prepareWith(backend, key));
    expect(op.issuedAt).toBe(iso(0));
    expect(op.expiresAt).toBe(iso(CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS));
    // The V2 default asks for V2 and sends no maxRecordTime, which V2's hash does not cover.
    expect(ledger.prepareSubmission.mock.calls[0]![0]).toMatchObject({
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    });
    expect("maxRecordTime" in ledger.prepareSubmission.mock.calls[0]![0]).toBe(
      false,
    );
    const v3 = await createTestBackend({
      now: () => NOW,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
    });
    expect(resultOf(await prepareWith(v3.backend, key)).expiresAt).toBe(
      iso(CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS),
    );
    expect(v3.ledger.prepareSubmission).toHaveBeenCalledWith(
      expect.objectContaining({
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
        maxRecordTime: iso(CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS),
      }),
    );
  });

  it("accepts an explicit 24-hour ttlMs, deduplicating for 24 hours plus the margin", async () => {
    const key = await createEd25519Key();
    let time = NOW;
    const { backend, ledger } = await createTestBackend({
      ttlMs: CANTON_PRIVY_MAX_PREPARED_TTL_MS,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
      now: () => time,
    });
    const op = resultOf(await prepareWith(backend, key));
    expect(op.expiresAt).toBe(iso(CANTON_PRIVY_MAX_PREPARED_TTL_MS));
    expect(ledger.prepareSubmission).toHaveBeenCalledWith(
      expect.objectContaining({
        maxRecordTime: iso(CANTON_PRIVY_MAX_PREPARED_TTL_MS),
      }),
    );
    time = NOW + 23 * HOUR;
    expect((await executeOp(backend, key, op)).status).toBe(200);
    expect(ledger.executeSubmissionAndWait).toHaveBeenCalledWith(
      expect.objectContaining({
        deduplicationPeriodMs:
          CANTON_PRIVY_MAX_PREPARED_TTL_MS +
          CANTON_PRIVY_CIP103_DEDUPLICATION_MARGIN_MS,
      }),
    );
  });

  it("refuses at construction a ttlMs above 24 hours, zero or negative", async () => {
    for (const ttlMs of [CANTON_PRIVY_MAX_PREPARED_TTL_MS + 1, 0, -1]) {
      await expect(createTestBackend({ ttlMs })).rejects.toMatchObject({
        code: "INVALID_SIGNING_REQUEST",
      });
    }
  });

  /** A V3 participant whose prepared transaction carries `maxRecordTime` (ISO-8601) instead of the requested one. */
  function v3LedgerCarrying(maxRecordTime: string | undefined) {
    const ledger = createTestLedger({ now: () => NOW });
    ledger.prepareSubmission.mockImplementation(async (input) =>
      buildPreparedTransaction({
        partyId: input.partyId,
        commandId: input.commandId,
        synchronizerId: input.synchronizerId,
        scheme: "HASHING_SCHEME_VERSION_V3",
        preparationTimeMs: NOW,
        ...(maxRecordTime !== undefined ? { maxRecordTime } : {}),
      }),
    );
    return ledger;
  }

  it("under V3, signs the requested maxRecordTime into the transaction and executes", async () => {
    const key = await createEd25519Key();
    const ledger = createTestLedger({ now: () => NOW });
    const { backend } = await createTestBackend({
      ledger,
      now: () => NOW,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
    });
    const op = resultOf(await prepareWith(backend, key));
    expect(op.expiresAt).toBe(iso(CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS));
    const prepared = (await ledger.prepareSubmission.mock.results[0]!
      .value) as { preparedTransaction: string };
    const metadata = PreparedTransaction.fromBinary(
      base64ToBytes(prepared.preparedTransaction),
    ).metadata;
    expect(metadata?.maxRecordTime).toBe(
      BigInt(NOW + CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS) * 1_000n,
    );
    expect((await executeOp(backend, key, op)).status).toBe(200);
  });

  it("clamps the expiry to an earlier maxRecordTime the prepared transaction carries", async () => {
    const key = await createEd25519Key();
    const ledger = v3LedgerCarrying(iso(2 * 60_000));
    let time = NOW;
    const { backend } = await createTestBackend({
      ledger,
      ttlMs: HOUR,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
      now: () => time,
    });
    const op = resultOf(await prepareWith(backend, key));
    expect(op.expiresAt).toBe(iso(2 * 60_000));
    // We still asked for the whole hour; the participant's earlier bound, in the signed bytes, wins.
    expect(ledger.prepareSubmission).toHaveBeenCalledWith(
      expect.objectContaining({ maxRecordTime: iso(HOUR) }),
    );
    time = NOW + 2 * 60_000;
    await expect(executeOp(backend, key, op)).resolves.toMatchObject({
      body: { error: { code: -32002 } },
    });
    expect(ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
  });

  it("ignores a maxRecordTime the port returns beside the transaction: only the signed bytes count", async () => {
    const key = await createEd25519Key();
    const ledger = createTestLedger({ now: () => NOW });
    const prepare = ledger.prepareSubmission.getMockImplementation()!;
    ledger.prepareSubmission.mockImplementation(
      async (input) =>
        ({
          ...(await prepare(input)),
          maxRecordTime: iso(60_000),
        }) as never,
    );
    const { backend } = await createTestBackend({
      ledger,
      ttlMs: HOUR,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
      now: () => NOW,
    });
    expect(resultOf(await prepareWith(backend, key)).expiresAt).toBe(iso(HOUR));
  });

  it("issues nothing when the prepared transaction's maxRecordTime is later than requested", async () => {
    const key = await createEd25519Key();
    for (const later of [iso(HOUR + 1), iso(DAY)]) {
      const ledger = v3LedgerCarrying(later);
      const { backend } = await createTestBackend({
        ledger,
        ttlMs: HOUR,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
        now: () => NOW,
      });
      await expect(prepareWith(backend, key)).resolves.toMatchObject({
        body: {
          error: {
            code: -32603,
            message:
              "The prepared transaction's maxRecordTime is later than requested; nothing was signed.",
            data: { submitted: false },
          },
        },
      });
    }
  });

  it("issues nothing when the prepared transaction's maxRecordTime leaves under a second to sign", async () => {
    const key = await createEd25519Key();
    for (const bound of [iso(-60_000), iso(0), iso(999)]) {
      const ledger = v3LedgerCarrying(bound);
      const { backend } = await createTestBackend({
        ledger,
        now: () => NOW,
        hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
      });
      await expect(prepareWith(backend, key)).resolves.toMatchObject({
        body: {
          error: {
            code: -32603,
            message:
              "The prepared transaction's maxRecordTime leaves no time to sign; nothing was signed.",
            data: { submitted: false },
          },
        },
      });
    }
  });

  it("under V2 (the default), sends no maxRecordTime into the transaction, and refuses a V2 transaction that carries one", async () => {
    const key = await createEd25519Key();
    const errors: CantonPrivyCip103ErrorEvent[] = [];
    const ledger = createTestLedger({ now: () => NOW });
    const { backend } = await createTestBackend({
      ledger,
      now: () => NOW,
      onError: (event) => errors.push(event),
    });
    // The backend sends no maxRecordTime under V2, so the real hash check passes.
    const op = resultOf(await prepareWith(backend, key));
    expect(op.expiresAt).toBe(iso(CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS));
    expect((await executeOp(backend, key, op)).status).toBe(200);
    // A participant that wrote it into a V2 transaction anyway: V2's hash does not cover it, so nothing is signed.
    ledger.prepareSubmission.mockImplementation(async (input) => ({
      ...(await buildPreparedTransaction({
        partyId: input.partyId,
        commandId: input.commandId,
        synchronizerId: input.synchronizerId,
        scheme: "HASHING_SCHEME_VERSION_V3",
        preparationTimeMs: NOW,
        maxRecordTime: iso(CANTON_PRIVY_DEFAULT_PREPARED_TTL_MS),
      })),
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    }));
    await expect(
      prepareWith(backend, key, mintAccept(), "cmd-v2"),
    ).resolves.toMatchObject({
      body: { error: { code: -32603, data: { submitted: false } } },
    });
    const cause = errors.at(-1)?.cause as { code?: unknown } | undefined;
    expect(cause?.code).toBe("FIELD_NOT_COVERED_BY_SCHEME");
  });

  it("clamps the expiry to a transfer's or burn request's executeBefore", async () => {
    const key = await createEd25519Key();
    const { backend, ledger } = await createTestBackend({
      ttlMs: HOUR,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
      now: () => NOW,
      authorizeCommand: async () => true,
    });
    const transfer = resultOf(
      await prepareWith(
        backend,
        key,
        nodeSdk.transfer({
          transfer: { sender: key.partyId, executeBefore: iso(3 * 60_000) },
        }),
        "transfer-1",
      ),
    );
    expect(transfer.expiresAt).toBe(iso(3 * 60_000));
    expect(ledger.prepareSubmission).toHaveBeenLastCalledWith(
      expect.objectContaining({ maxRecordTime: iso(3 * 60_000) }),
    );
    const burn = resultOf(
      await prepareWith(
        backend,
        key,
        nodeSdk.requestBurn({
          burn: { holder: key.partyId, executeBefore: iso(4 * 60_000) },
        }),
        "burn-1",
      ),
    );
    expect(burn.expiresAt).toBe(iso(4 * 60_000));
    // A later executeBefore leaves ttlMs in charge.
    const later = resultOf(
      await prepareWith(
        backend,
        key,
        nodeSdk.transfer({
          transfer: { sender: key.partyId, executeBefore: iso(DAY) },
        }),
        "transfer-2",
      ),
    );
    expect(later.expiresAt).toBe(iso(HOUR));
  });

  it("clamps the expiry to 24 hours after a transfer's requestedAt, less a safety margin (Splice 0.10.x)", async () => {
    const key = await createEd25519Key();
    const { backend, ledger } = await createTestBackend({
      ttlMs: DAY,
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3",
      now: () => NOW,
      authorizeCommand: async () => true,
    });
    // node-sdk stamps requestedAt at now - 60 s: a full 24-hour window would end 1 minute after the limit.
    const transfer = resultOf(
      await prepareWith(
        backend,
        key,
        nodeSdk.transfer({
          transfer: {
            sender: key.partyId,
            requestedAt: iso(-60_000),
            executeBefore: iso(2 * DAY),
          },
        }),
        "transfer-fresh",
      ),
    );
    const limit = NOW - 60_000 + DAY - 5 * 60_000;
    expect(transfer.expiresAt).toBe(new Date(limit).toISOString());
    expect(Date.parse(transfer.expiresAt)).toBeLessThan(NOW - 60_000 + DAY);
    expect(ledger.prepareSubmission).toHaveBeenLastCalledWith(
      expect.objectContaining({ maxRecordTime: new Date(limit).toISOString() }),
    );
    // A shorter ttlMs or executeBefore still wins.
    const short = resultOf(
      await prepareWith(
        backend,
        key,
        nodeSdk.transfer({
          transfer: {
            sender: key.partyId,
            requestedAt: iso(-60_000),
            executeBefore: iso(HOUR),
          },
        }),
        "transfer-short",
      ),
    );
    expect(short.expiresAt).toBe(iso(HOUR));
    // A burn request is not a Splice transfer: its expiry ignores requestedAt.
    const burn = resultOf(
      await prepareWith(
        backend,
        key,
        nodeSdk.requestBurn({
          burn: {
            holder: key.partyId,
            requestedAt: iso(-60_000),
            executeBefore: iso(2 * DAY),
          },
        }),
        "burn-old",
      ),
    );
    expect(burn.expiresAt).toBe(iso(DAY));
  });

  it("refuses a transfer whose requestedAt is too old to approve, even under a permissive policy", async () => {
    const key = await createEd25519Key();
    const { backend, ledger } = await createTestBackend({
      ttlMs: DAY,
      now: () => NOW,
      authorizeCommand: async () => true,
    });
    // Inside the safety margin of the 24-hour limit, or past it.
    for (const requestedAt of [iso(-DAY + 5 * 60_000), iso(-DAY - 1)]) {
      await expect(
        prepareWith(
          backend,
          key,
          nodeSdk.transfer({
            transfer: { sender: key.partyId, requestedAt },
          }),
        ),
      ).resolves.toMatchObject({
        status: 400,
        body: {
          error: {
            code: -32602,
            message:
              "The transfer's requestedAt is too old to sign or approve it.",
            data: { submitted: false },
          },
        },
      });
    }
    expect(ledger.prepareSubmission).not.toHaveBeenCalled();
  });

  it("refuses a past executeBefore before preparing, even under a permissive policy", async () => {
    const key = await createEd25519Key();
    const { backend, ledger } = await createTestBackend({
      now: () => NOW,
      authorizeCommand: async () => true,
    });
    for (const executeBefore of [iso(-1), iso(0), iso(999)]) {
      await expect(
        prepareWith(
          backend,
          key,
          nodeSdk.transfer({
            transfer: { sender: key.partyId, executeBefore },
          }),
        ),
      ).resolves.toMatchObject({
        status: 400,
        body: {
          error: {
            code: -32602,
            message:
              "The command's executeBefore leaves no time to sign or approve it.",
            data: { submitted: false },
          },
        },
      });
    }
    expect(ledger.prepareSubmission).not.toHaveBeenCalled();
  });
});

describe("V2 transfer instructions and NFT items", () => {
  const TRANSFER_INSTRUCTION_V2 =
    "#splice-api-token-transfer-instruction-v2:Splice.Api.Token.TransferInstructionV2:TransferInstruction";
  // node-sdk's `transferInstructionV2Command`: the wallet acts as its own party alone.
  const v2 = (
    choice: string,
    argument: unknown = { actors: [ALICE], extraArgs: extraArgs() },
    templateId: string = TRANSFER_INSTRUCTION_V2,
  ): CantonPrivyCip103Command => ({
    ExerciseCommand: {
      templateId,
      contractId: "00ff",
      choice,
      choiceArgument: argument as Record<string, unknown>,
    },
  });
  const CHOICES = [
    ["TransferInstruction_Accept", "acceptTransferOfferV2"],
    ["TransferInstruction_Reject", "rejectTransferOfferV2"],
    ["TransferInstruction_Withdraw", "withdrawTransferOfferV2"],
  ] as const;

  it("allow accept, reject and withdraw through V2 when the caller acts alone, and read them back", () => {
    for (const [choice, action] of CHOICES) {
      expect([choice, allowed(v2(choice))]).toEqual([choice, true]);
      expect(parseCantonPrivyTokenWalletCommand(v2(choice))).toEqual({
        action,
        contractId: "00ff",
        actors: [ALICE],
        choiceContext: extraArgs().context.values,
      });
    }
    // The V1 rules are unchanged beside them.
    expect(allowed(nodeSdk.instruction("TransferInstruction_Accept"))).toBe(
      true,
    );
  });

  it("refuse wrong actors, extra or missing fields, and the V1 argument under V2 (or V2's under V1)", () => {
    const context = extraArgs();
    const refusedArguments: unknown[] = [
      { actors: [BOB], extraArgs: context },
      { actors: [ALICE, BOB], extraArgs: context },
      { actors: [BOB, ALICE], extraArgs: context },
      { actors: [ALICE, ALICE], extraArgs: context },
      { actors: [], extraArgs: context },
      { actors: ALICE, extraArgs: context },
      { actors: ["alice"], extraArgs: context },
      { actors: [` ${ALICE}`], extraArgs: context },
      { actors: [ALICE] },
      { extraArgs: context },
      { actors: [ALICE], extraArgs: context, extra: 1 },
      { actors: [ALICE], extraArgs: context, reason: "no" },
      {
        actors: [ALICE],
        extraArgs: { ...context, meta: { values: { k: "v" } } },
      },
      { actors: [ALICE], extraArgs: { context: context.context } },
      { actors: [ALICE], extraArgs: null },
      null,
      [],
    ];
    for (const [choice] of CHOICES) {
      for (const argument of refusedArguments) {
        expect([choice, argument, allowed(v2(choice, argument))]).toEqual([
          choice,
          argument,
          false,
        ]);
      }
      // V1's `{extraArgs}` under the V2 interface, and V2's `{actors, extraArgs}` under V1.
      expect(allowed(v2(choice, { extraArgs: context }))).toBe(false);
      expect(
        allowed(
          nodeSdk.instruction(choice, { actors: [ALICE], extraArgs: context }),
        ),
      ).toBe(false);
    }
  });

  it("refuse an unknown interface, version or choice, the package-ID form and other command kinds", () => {
    const refused = [
      v2(
        "TransferInstruction_Accept",
        undefined,
        "#splice-api-token-transfer-instruction-v3:Splice.Api.Token.TransferInstructionV3:TransferInstruction",
      ),
      v2(
        "TransferInstruction_Accept",
        undefined,
        "#splice-api-token-transfer-instruction-v2:Splice.Api.Token.TransferInstructionV2:TransferFactory",
      ),
      v2(
        "TransferInstruction_Accept",
        undefined,
        "#fairmint-placeholder-splice-api-token-non-fungible-v1:Splice.Api.Token.NonFungible.V1:Nft",
      ),
      v2(
        "TransferInstruction_Accept",
        undefined,
        `${"a".repeat(64)}:Splice.Api.Token.TransferInstructionV2:TransferInstruction`,
      ),
      v2("TransferInstruction_Update"),
      v2("TransferFactory_Transfer"),
      v2("Archive"),
      {
        ExerciseByKeyCommand: {
          templateId: TRANSFER_INSTRUCTION_V2,
          contractKey: ALICE,
          choice: "TransferInstruction_Accept",
          choiceArgument: { actors: [ALICE], extraArgs: extraArgs() },
        },
      },
    ];
    for (const command of refused) {
      expect([JSON.stringify(command), allowed(command)]).toEqual([
        JSON.stringify(command),
        false,
      ]);
      expect(parseCantonPrivyTokenWalletCommand(command)).toBeNull();
    }
  });

  it("is in the default policy, and narrows out with actions", async () => {
    const policy = cantonPrivyTokenWalletPolicy({ now: () => NOW });
    expect(
      await policy({
        command: v2("TransferInstruction_Accept"),
        account: ACCOUNT,
      }),
    ).toBe(true);
    expect(
      await policy({
        command: v2("TransferInstruction_Accept", {
          actors: [BOB],
          extraArgs: extraArgs(),
        }),
        account: ACCOUNT,
      }),
    ).toBe(false);
    const v1Only = cantonPrivyTokenWalletPolicy({
      actions: ["acceptTransferOffer"],
      now: () => NOW,
    });
    expect(
      await v1Only({
        command: v2("TransferInstruction_Accept"),
        account: ACCOUNT,
      }),
    ).toBe(false);
  });

  describe("approval prompts", () => {
    function intent(
      command: CantonPrivyCip103Command,
    ): CantonPrivySigningIntent {
      return {
        kind: "transaction",
        partyId: ALICE,
        commandId: "cmd-1",
        command,
        disclosedContracts: [],
        prepared: {
          protocol: "canton-privy",
          version: 1,
          audience: "app",
          operationId: "op",
          requestId: "cmd-1",
          purpose: "interactive-submission",
          partyId: ALICE,
          publicKeyBase64: "k",
          publicKeyFingerprint: "f",
          synchronizerId: "s",
          payloadHex: "00",
          payloadBase64: "AA==",
          issuedAt: iso(0),
          expiresAt: iso(5 * 60_000),
        },
      };
    }
    const detail = (
      prompt: ReturnType<typeof describeCantonPrivySigningIntent>,
      label: string,
    ) => prompt.details.find((line) => line.label === label)?.value;
    // An equity certificate's instrument id has the profile's form; the ids here are made up.
    const CERTIFICATE_ID =
      "cip-tbd-nft/id:nft/00000000-0000-4000-8000-000000000001/00000000-0000-4000-8000-000000000002";
    const certificateOffer = (
      item: unknown = { kind: "equity-certificate", mode: "soulbound" },
      amount = "1.0",
    ) => ({
      contractId: "00ff",
      sender: ADMIN,
      receiver: ALICE,
      amount,
      instrumentId: { admin: ADMIN, id: CERTIFICATE_ID },
      memo: null,
      item: item as { kind: "equity-certificate"; mode: "soulbound" },
    });

    it("names an equity certificate offer as the certificate, never as an amount or a transfer", () => {
      const knownContracts = {
        transferOffers: { incoming: [certificateOffer()] },
      };
      for (const command of [
        v2("TransferInstruction_Accept"),
        nodeSdk.instruction("TransferInstruction_Accept"),
      ]) {
        const accept = describeCantonPrivySigningIntent(intent(command), {
          knownContracts,
        });
        expect(accept.title).toBe("Accept equity certificate");
        expect(accept.buttonText).toBe("Accept");
        expect(accept.description.split("\n")[0]).toBe(
          `Accept equity certificate "${CERTIFICATE_ID}" from ${ADMIN}.`,
        );
        expect(detail(accept, "Item")).toBe(
          "Equity certificate, soulbound (it cannot be transferred)",
        );
        expect(detail(accept, "Instrument")).toBe(CERTIFICATE_ID);
        expect(detail(accept, "Instrument admin")).toBe(ADMIN);
        expect(detail(accept, "Amount")).toBeUndefined();
        expect(accept.description).not.toMatch(/transfer offer|1\.0 of/u);
      }
      const reject = describeCantonPrivySigningIntent(
        intent(v2("TransferInstruction_Reject")),
        { knownContracts },
      );
      expect(reject.title).toBe("Reject equity certificate");
      expect(reject.description.split("\n")[0]).toBe(
        `Reject equity certificate "${CERTIFICATE_ID}" from ${ADMIN}.`,
      );
      // The sender's side of a soulbound offer: withdrawing stops delivery, nothing is sent back.
      const withdraw = describeCantonPrivySigningIntent(
        intent(v2("TransferInstruction_Withdraw")),
        {
          knownContracts: {
            transferOffers: {
              outgoing: [
                { ...certificateOffer(), sender: ALICE, receiver: BOB },
              ],
            },
          },
        },
      );
      expect(withdraw.title).toBe("Withdraw equity certificate offer");
      expect(withdraw.description.split("\n")[0]).toBe(
        `Withdraw the offer of equity certificate "${CERTIFICATE_ID}" to ${BOB}; it is not delivered.`,
      );
      expect(withdraw.description).not.toMatch(/transfer offer|come back/u);
    });

    it("names a transferable NFT, and falls back to an unknown offer for a mark that does not read", () => {
      const nft = describeCantonPrivySigningIntent(
        intent(v2("TransferInstruction_Accept")),
        {
          knownContracts: {
            transferOffers: {
              incoming: [
                certificateOffer({ kind: "nft", mode: "transferable" }, "1"),
              ],
            },
          },
        },
      );
      expect(nft.title).toBe("Accept NFT");
      expect(detail(nft, "Item")).toBe("NFT, transferable");
      for (const [item, amount] of [
        [{ kind: "equity-certificate", mode: "soulbound" }, "2.0"],
        [{ kind: "equity-certificate", mode: "soulbound" }, "0.5"],
        [{ kind: "share", mode: "soulbound" }, "1.0"],
        [{ kind: "equity-certificate", mode: "frozen" }, "1.0"],
        [null, "1.0"],
      ] as const) {
        const prompt = describeCantonPrivySigningIntent(
          intent(v2("TransferInstruction_Accept")),
          {
            knownContracts: {
              transferOffers: { incoming: [certificateOffer(item, amount)] },
            },
          },
        );
        expect(prompt.title).toBe("Accept transfer offer");
        expect(prompt.description.split("\n")[0]).toBe(
          "Accept a transfer offer.",
        );
      }
    });

    it("shows a V2 command with any actor but the signer raw", () => {
      for (const actors of [[BOB], [ALICE, BOB]]) {
        const prompt = describeCantonPrivySigningIntent(
          intent(
            v2("TransferInstruction_Accept", {
              actors,
              extraArgs: extraArgs(),
            }),
          ),
          {
            knownContracts: {
              transferOffers: { incoming: [certificateOffer()] },
            },
          },
        );
        expect(prompt.title).toBe("Approve Canton transaction");
      }
    });

    it("never describes a transfer that spends a known soulbound item as a send", () => {
      const nfts = [{ contractId: "00c1", nft: { mode: "soulbound" } }];
      const prompt = describeCantonPrivySigningIntent(
        intent(nodeSdk.transfer()),
        { knownContracts: { nfts } },
      );
      expect(prompt.title).toBe("Approve Canton transaction");
      const transferable = describeCantonPrivySigningIntent(
        intent(nodeSdk.transfer()),
        {
          knownContracts: {
            nfts: [{ contractId: "00c1", nft: { mode: "transferable" } }],
          },
        },
      );
      expect(transferable.title).toBe("Send tokens");
    });
  });
});
