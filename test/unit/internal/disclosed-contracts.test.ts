/** The disclosed-contracts policy (D6): rule-declared templates, enforced by default, and the app's own hook. */
import { describe, expect, it, vi } from "vitest";

import type {
  Cip103Account,
  Cip103Command,
  Cip103DisclosedContract,
} from "../../../src/index.js";
import {
  TOKEN_WALLET_ACTIONS,
  allowChoices,
  tokenStandardPolicy,
  type CantonPrivyCommandDecision,
  type CantonPrivyCommandPolicy,
  type CantonRule,
} from "../../../src/server.js";
import {
  AMULET_REGISTRY_DISCLOSURES,
  DA_UTILITY_REGISTRY_DISCLOSURES,
  expectedDisclosure,
} from "../../../src/internal/disclosed-contracts.js";
import {
  AUDIENCE,
  NETWORK_ID,
  SECRET,
  backendFor,
  createEd25519Key,
  createTestLedger,
  createTestPartyLedger,
} from "../../support/index.js";

const ALICE = `alice::1220${"4".repeat(64)}`;
const ACCOUNT: Cip103Account = { partyId: ALICE, publicKeyDer: "unused" };
const PACKAGE_ID = "a".repeat(64);
const MINT_OFFER =
  "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer";
const NOTE = "#notes:Notes.Note:Note";

function mintAccept(): Cip103Command {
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

function mintReject(): Cip103Command {
  return {
    ExerciseCommand: {
      templateId: MINT_OFFER,
      contractId: "00d1",
      choice: "MintOffer_Reject",
      choiceArgument: { reason: "Rejected by the holder", extraArgs: null },
    },
  };
}

function noteArchive(): Cip103Command {
  return {
    ExerciseCommand: {
      templateId: NOTE,
      contractId: "00n1",
      choice: "Note_Archive",
      choiceArgument: {},
    },
  };
}

function disclosed(
  templateId: string | undefined,
  contractId = "00c1",
): Cip103DisclosedContract {
  return {
    ...(templateId !== undefined ? { templateId } : {}),
    contractId,
    createdEventBlob: "YmxvYg==",
  };
}

const NO_LEDGER = {
  read: async () => {
    throw new Error("not read");
  },
};

function check(
  policy: CantonPrivyCommandPolicy,
  commands: readonly Cip103Command[],
  disclosedContracts: readonly Cip103DisclosedContract[],
): Promise<CantonPrivyCommandDecision> {
  return policy.check({
    operation: "prepare",
    caller: undefined,
    account: ACCOUNT,
    commands,
    disclosedContracts,
    ledger: NO_LEDGER,
  });
}

const REFUSED = { allow: false, code: "DISCLOSED_CONTRACT_REFUSED" };

describe("disclosed contracts, default token policy", () => {
  const policy = tokenStandardPolicy();

  it("allows an empty disclosure list, and a command that expects none", async () => {
    await expect(check(policy, [mintAccept()], [])).resolves.toEqual({
      allow: true,
    });
    await expect(check(policy, [mintReject()], [])).resolves.toEqual({
      allow: true,
    });
  });

  it("allows the registries' choice-context templates, in package-name and package-id form", async () => {
    const contracts = [
      ...DA_UTILITY_REGISTRY_DISCLOSURES,
      ...AMULET_REGISTRY_DISCLOSURES,
    ].flatMap((reference, index) => [
      disclosed(reference, `00a${index}`),
      disclosed(
        `${PACKAGE_ID}:${reference.slice(reference.indexOf(":") + 1)}`,
        `00b${index}`,
      ),
    ]);
    await expect(check(policy, [mintAccept()], contracts)).resolves.toEqual({
      allow: true,
    });
  });

  it("refuses an unexpected template, a missing templateId and another package name before the ledger", async () => {
    const refusals: readonly (readonly Cip103DisclosedContract[])[] = [
      [disclosed(NOTE)],
      [disclosed(`${PACKAGE_ID}:Notes.Note:Note`)],
      [disclosed(undefined)],
      // The same Module:Entity under another package name is not the expected template.
      [disclosed("#not-da:Utility.Registry.App.V0.Model.Mint:MintOffer")],
      [disclosed("Utility.Registry.App.V0.Model.Mint:MintOffer")],
      [disclosed(`${PACKAGE_ID}:MintOffer`)],
      [disclosed(MINT_OFFER, "00c1"), disclosed(NOTE, "00c2")],
    ];
    for (const contracts of refusals) {
      await expect(check(policy, [mintAccept()], contracts)).resolves.toEqual(
        expect.objectContaining(REFUSED),
      );
    }
    // A command whose rule expects nothing refuses any disclosure, even a registry template.
    await expect(
      check(policy, [mintReject()], [disclosed(MINT_OFFER)]),
    ).resolves.toEqual(expect.objectContaining(REFUSED));
  });

  it("expects what any of the submission's commands' rules expect", async () => {
    await expect(
      check(policy, [mintReject(), mintAccept()], [disclosed(MINT_OFFER)]),
    ).resolves.toEqual({ allow: true });
  });

  it("still denies a command no rule allows, without a disclosure code", async () => {
    await expect(check(policy, [noteArchive()], [])).resolves.toEqual({
      allow: false,
    });
  });
});

describe("disclosed contracts, allowChoices", () => {
  const rule: CantonRule = {
    templateId: NOTE,
    choice: "Note_Archive",
    disclosed: ["#notes:Notes.Registry:NoteRules"],
    describe: () => ({
      title: "Archive note",
      description: "Archives the note.",
      buttonText: "Archive",
    }),
  };

  it("allows the rule's declared templates and refuses anything else", async () => {
    const policy = allowChoices([rule]);
    await expect(
      check(
        policy,
        [noteArchive()],
        [disclosed("#notes:Notes.Registry:NoteRules")],
      ),
    ).resolves.toEqual({ allow: true });
    await expect(
      check(
        policy,
        [noteArchive()],
        [disclosed(`${PACKAGE_ID}:Notes.Registry:NoteRules`)],
      ),
    ).resolves.toEqual({ allow: true });
    await expect(
      check(policy, [noteArchive()], [disclosed(NOTE)]),
    ).resolves.toEqual(expect.objectContaining(REFUSED));
    // A rule without disclosed expects none.
    const bare = allowChoices([{ templateId: NOTE, choice: "Note_Archive" }]);
    await expect(check(bare, [noteArchive()], [])).resolves.toEqual({
      allow: true,
    });
    await expect(
      check(
        bare,
        [noteArchive()],
        [disclosed("#notes:Notes.Registry:NoteRules")],
      ),
    ).resolves.toEqual(expect.objectContaining(REFUSED));
  });

  it("is usable as describers: templateId, choice and describe", () => {
    const describers: readonly {
      readonly templateId: string;
      readonly choice?: string;
      readonly describe?: (argument: unknown) => { readonly title: string };
    }[] = [rule];
    expect(describers[0]?.describe?.({}).title).toBe("Archive note");
  });

  it("refuses a malformed disclosed list or describe at construction", () => {
    for (const bad of [
      { ...rule, disclosed: ["Notes.Registry:NoteRules"] },
      { ...rule, disclosed: "#notes:Notes.Registry:NoteRules" },
      { ...rule, disclosed: [1] },
      { ...rule, describe: "Archive" },
    ]) {
      expect(() => allowChoices([bad as unknown as CantonRule])).toThrow(
        expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }),
      );
    }
  });

  it("publishes the expected templates on the registry-backed default rules only", () => {
    const expecting = Object.entries(TOKEN_WALLET_ACTIONS)
      .filter(([, rule]) => (rule.disclosed ?? []).length > 0)
      .map(([action]) => action)
      .sort();
    expect(expecting).toEqual(
      [
        "burn.request",
        "mintOffer.accept",
        "transfer",
        "transfer.accept",
        "transfer.reject",
        "transfer.withdraw",
      ].sort(),
    );
  });
});

describe("disclosed contracts, tokenStandardPolicy hook", () => {
  it("replaces the caller's list with the hook's, in place of the rules' templates", async () => {
    const replacement = [disclosed(NOTE, "00r1")];
    const hook = vi.fn(async () => replacement);
    const policy = tokenStandardPolicy({ disclosedContracts: hook });
    const caller = [disclosed(`${PACKAGE_ID}:Other.Registry:Rules`)];
    await expect(check(policy, [mintAccept()], caller)).resolves.toEqual({
      allow: true,
      replaceDisclosedContracts: replacement,
    });
    expect(hook).toHaveBeenCalledWith(caller, [mintAccept()]);
    // Asked only once the commands are allowed.
    hook.mockClear();
    await expect(check(policy, [noteArchive()], caller)).resolves.toEqual({
      allow: false,
    });
    expect(hook).not.toHaveBeenCalled();
  });

  it("validates: the hook may return the caller's list, or an empty one", async () => {
    const policy = tokenStandardPolicy({
      disclosedContracts: (contracts) => contracts,
    });
    const caller = [disclosed(MINT_OFFER)];
    await expect(check(policy, [mintAccept()], caller)).resolves.toEqual({
      allow: true,
      replaceDisclosedContracts: caller,
    });
    const none = tokenStandardPolicy({ disclosedContracts: () => [] });
    await expect(check(none, [mintAccept()], caller)).resolves.toEqual({
      allow: true,
      replaceDisclosedContracts: [],
    });
  });

  it("denies on a throw, a rejection or anything but a list", async () => {
    for (const hook of [
      () => {
        throw new Error("no");
      },
      async () => Promise.reject(new Error("no")),
      () => null,
      () => ({ contracts: [] }),
    ]) {
      const policy = tokenStandardPolicy({
        disclosedContracts: hook as never,
      });
      await expect(check(policy, [mintAccept()], [])).resolves.toEqual(
        expect.objectContaining(REFUSED),
      );
    }
    expect(() =>
      tokenStandardPolicy({ disclosedContracts: [] as never }),
    ).toThrow(expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }));
  });
});

describe("expectedDisclosure", () => {
  it("matches package-name form exactly and package-id form by Module:Entity", () => {
    const expected = new Set([MINT_OFFER]);
    expect(expectedDisclosure(MINT_OFFER, expected)).toBe(true);
    expect(
      expectedDisclosure(
        `${PACKAGE_ID}:Utility.Registry.App.V0.Model.Mint:MintOffer`,
        expected,
      ),
    ).toBe(true);
    for (const id of [
      undefined,
      1,
      "",
      ":Utility.Registry.App.V0.Model.Mint:MintOffer",
      `${PACKAGE_ID.toUpperCase()}:Utility.Registry.App.V0.Model.Mint:MintOffer`,
      `${PACKAGE_ID}:Utility.Registry.App.V0.Model.Mint:MintOffer:Extra`,
      "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:Other",
    ]) {
      expect([id, expectedDisclosure(id, expected)]).toEqual([id, false]);
    }
  });
});

describe("disclosed contracts through the server", () => {
  it("refuses an unexpected disclosure with DISCLOSED_CONTRACT_REFUSED and submitted: false, before the ledger", async () => {
    const key = await createEd25519Key();
    const ledger = createTestLedger();
    const backend = await backendFor<string>({
      networkId: NETWORK_ID,
      audience: AUDIENCE,
      secret: SECRET,
      ledger,
      parties: createTestPartyLedger(),
      synchronizerId: "s1",
      policy: {
        writes: () => true,
        account: async (_auth, claimed) => claimed,
      },
    });
    const prepare = (disclosedContracts: readonly Cip103DisclosedContract[]) =>
      backend.handle(
        {
          protocol: "canton-privy-rpc",
          version: 1,
          op: "prepare",
          account: { partyId: key.partyId, publicKeyDer: key.publicKeyDer },
          params: {
            commandId: `cmd-${disclosedContracts.length}`,
            command: mintAccept(),
            disclosedContracts,
          },
        },
        "session",
      );
    await expect(prepare([disclosed(NOTE)])).resolves.toMatchObject({
      body: {
        error: {
          code: -32000,
          data: {
            category: "not-allowed",
            submitted: false,
            backendCode: "DISCLOSED_CONTRACT_REFUSED",
          },
        },
      },
    });
    expect(ledger.prepareSubmission).not.toHaveBeenCalled();
    await expect(prepare([])).resolves.toMatchObject({ status: 200 });
    expect(ledger.prepareSubmission).toHaveBeenCalledTimes(1);
  });
});
