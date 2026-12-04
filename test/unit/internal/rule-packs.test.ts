/** The named rule packs and `tokenStandardPolicy({ packs })`. */
import { describe, expect, it } from "vitest";

import {
  CNTN_TOKEN_ACTIONS,
  DEFAULT_TOKEN_ACTIONS,
  type Cip103Account,
  type Cip103Command,
} from "../../../src/index.js";
import {
  TOKEN_WALLET_ACTIONS,
  allocationPack,
  amuletPack,
  cntnRegistryPack,
  tokenStandardPack,
  tokenStandardPolicy,
  type CantonPrivyCommandPolicy,
  type CantonRulePack,
} from "../../../src/server.js";

const ALICE = `alice::1220${"4".repeat(64)}`;
const ACCOUNT: Cip103Account = { partyId: ALICE, publicKeyDer: "unused" };
const NO_LEDGER = {
  read: async () => {
    throw new Error("not read");
  },
};

const mintAccept: Cip103Command = {
  ExerciseCommand: {
    templateId:
      "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
    contractId:
      "00d100000000000000000000000000000000000000000000000000000000000000",
    choice: "MintOffer_Accept",
    choiceArgument: {
      extraArgs: { context: { values: {} }, meta: { values: {} } },
    },
  },
};
const lockRelease: Cip103Command = {
  ExerciseCommand: {
    templateId: "#splice-amulet:Splice.Amulet:LockedAmulet",
    contractId:
      "00e100000000000000000000000000000000000000000000000000000000000000",
    choice: "LockedAmulet_OwnerExpireLockV2",
    choiceArgument: {},
  },
};

async function allows(
  policy: CantonPrivyCommandPolicy,
  command: Cip103Command,
): Promise<boolean> {
  const decision = await policy.check({
    operation: "prepare",
    caller: undefined,
    account: ACCOUNT,
    commands: [command],
    disclosedContracts: [],
    ledger: NO_LEDGER,
  });
  return decision.allow;
}

const PACKS = [tokenStandardPack, cntnRegistryPack, amuletPack] as const;

describe("rule packs", () => {
  it("together are exactly DEFAULT_TOKEN_ACTIONS, and the organization default is the first two", () => {
    expect(PACKS.flatMap((pack) => pack.actions)).toEqual([
      ...DEFAULT_TOKEN_ACTIONS,
    ]);
    expect(
      [tokenStandardPack, cntnRegistryPack].flatMap((pack) => pack.actions),
    ).toEqual([...CNTN_TOKEN_ACTIONS]);
    expect(CNTN_TOKEN_ACTIONS).not.toContain("lock.release");
  });

  it("name their actions, and carry the published rule of each, frozen", () => {
    expect(PACKS.map((pack) => pack.name)).toEqual([
      "tokenStandard",
      "cntnRegistry",
      "amulet",
    ]);
    expect(tokenStandardPack.actions).toEqual([
      "transfer",
      "transfer.accept",
      "transfer.reject",
      "transfer.withdraw",
    ]);
    expect(cntnRegistryPack.actions).toEqual([
      "mintOffer.accept",
      "mintOffer.reject",
      "burn.request",
      "burn.cancel",
      "preapproval.create",
      "preapproval.remove",
    ]);
    expect(amuletPack.actions).toEqual(["lock.release"]);
    expect(allocationPack.name).toBe("allocation");
    expect(allocationPack.actions).toEqual([
      "allocation.allocate",
      "allocation.withdraw",
      "allocation.execute",
    ]);
    for (const pack of [...PACKS, allocationPack]) {
      expect(Object.isFrozen(pack)).toBe(true);
      expect(Object.isFrozen(pack.actions)).toBe(true);
      expect(Object.isFrozen(pack.rules)).toBe(true);
      for (const rule of pack.rules) expect(Object.isFrozen(rule)).toBe(true);
    }
    // The CNTN registry and Amulet packs: exactly the published V1 rule of each action.
    for (const pack of [cntnRegistryPack, amuletPack]) {
      expect(pack.rules).toEqual(
        pack.actions.map(
          (action) =>
            TOKEN_WALLET_ACTIONS[action as keyof typeof TOKEN_WALLET_ACTIONS],
        ),
      );
    }
  });

  it("carry each CIP-56 action's V1 rule, then its V2 rule (token standard), and the allocations' V1 and V2 rules", () => {
    const v1 =
      "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1";
    const v2 =
      "#splice-api-token-transfer-instruction-v2:Splice.Api.Token.TransferInstructionV2";
    expect(
      tokenStandardPack.rules.map((rule) => [rule.templateId, rule.choice]),
    ).toEqual([
      [`${v1}:TransferFactory`, "TransferFactory_Transfer"],
      [`${v2}:TransferFactory`, "TransferFactory_Transfer"],
      [`${v1}:TransferInstruction`, "TransferInstruction_Accept"],
      [`${v2}:TransferInstruction`, "TransferInstruction_Accept"],
      [`${v1}:TransferInstruction`, "TransferInstruction_Reject"],
      [`${v2}:TransferInstruction`, "TransferInstruction_Reject"],
      [`${v1}:TransferInstruction`, "TransferInstruction_Withdraw"],
      [`${v2}:TransferInstruction`, "TransferInstruction_Withdraw"],
    ]);
    tokenStandardPack.actions.forEach((action, index) => {
      expect(tokenStandardPack.rules[2 * index]).toBe(
        TOKEN_WALLET_ACTIONS[action as keyof typeof TOKEN_WALLET_ACTIONS],
      );
    });
    expect(
      allocationPack.rules.map((rule) => [rule.templateId, rule.choice]),
    ).toEqual([
      [
        "#splice-api-token-allocation-instruction-v1:Splice.Api.Token.AllocationInstructionV1:AllocationFactory",
        "AllocationFactory_Allocate",
      ],
      [
        "#splice-api-token-allocation-instruction-v2:Splice.Api.Token.AllocationInstructionV2:AllocationFactory",
        "AllocationFactory_Allocate",
      ],
      [
        "#splice-api-token-allocation-v1:Splice.Api.Token.AllocationV1:Allocation",
        "Allocation_Withdraw",
      ],
      [
        "#splice-api-token-allocation-v2:Splice.Api.Token.AllocationV2:Allocation",
        "Allocation_Withdraw",
      ],
      [
        "#splice-api-token-allocation-v1:Splice.Api.Token.AllocationV1:Allocation",
        "Allocation_ExecuteTransfer",
      ],
    ]);
    // Allocations are no published token-wallet action: an app's allowChoices(Object.values(TOKEN_WALLET_ACTIONS))
    // gains none of them.
    for (const rule of allocationPack.rules) {
      expect(Object.values(TOKEN_WALLET_ACTIONS)).not.toContain(rule);
    }
  });

  it("add their actions to a narrowed policy", async () => {
    const narrowed = tokenStandardPolicy({ actions: ["transfer"] });
    expect(await allows(narrowed, mintAccept)).toBe(false);
    expect(await allows(narrowed, lockRelease)).toBe(false);

    const withRegistry = tokenStandardPolicy({
      actions: ["transfer"],
      packs: [cntnRegistryPack],
    });
    expect(await allows(withRegistry, mintAccept)).toBe(true);
    expect(await allows(withRegistry, lockRelease)).toBe(false);

    const amuletOnly = tokenStandardPolicy({
      actions: [],
      packs: [amuletPack],
    });
    expect(await allows(amuletOnly, lockRelease)).toBe(true);
    expect(await allows(amuletOnly, mintAccept)).toBe(false);
  });

  it("alone are the whole list, and tolerate overlap with actions", async () => {
    const registryOnly = tokenStandardPolicy({ packs: [cntnRegistryPack] });
    expect(await allows(registryOnly, mintAccept)).toBe(true);
    expect(await allows(registryOnly, lockRelease)).toBe(false);

    const policy = tokenStandardPolicy({ packs: [...PACKS, amuletPack] });
    expect(await allows(policy, mintAccept)).toBe(true);
    expect(await allows(policy, lockRelease)).toBe(true);

    expect(await allows(tokenStandardPolicy({ packs: [] }), lockRelease)).toBe(
      false,
    );
    expect(await allows(tokenStandardPolicy(), lockRelease)).toBe(true);
  });

  it("refuse anything but the SDK's own packs when the policy is built", () => {
    // The type is branded, so a copy needs a cast to compile; the runtime check still refuses it.
    const copy = {
      name: amuletPack.name,
      actions: [...amuletPack.actions],
      rules: [...amuletPack.rules],
    } as unknown as CantonRulePack;
    const invalid: unknown[] = [
      [copy],
      [{ ...tokenStandardPack }],
      [{ name: "allocation", actions: ["allocation.allocate"], rules: [] }],
      [{ ...allocationPack }],
      [null],
      ["tokenStandard"],
      tokenStandardPack,
      "amulet",
      null,
    ];
    for (const packs of invalid) {
      expect(() =>
        tokenStandardPolicy({ packs: packs as readonly CantonRulePack[] }),
      ).toThrow(
        expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }) as Error,
      );
    }
  });
});
