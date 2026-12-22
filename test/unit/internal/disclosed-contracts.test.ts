/** The disclosed-contracts policy: rule-declared templates, enforced by default, and the app's own hook. */
import { describe, expect, it, vi } from "vitest";

import type {
  Cip103Account,
  Cip103Command,
  Cip103DisclosedContract,
} from "../../../src/index.js";
import { CantonProviderError } from "../../../src/core/rpc-errors.js";
import { assertCommandAllowed } from "../../../src/server/backend/prepare.js";
import {
  TOKEN_WALLET_ACTIONS,
  allowChoices,
  cantonPrivyOrganizationTokenActions,
  tokenStandardPolicy,
  type CantonDisclosedContractsHook,
  type CantonPrivyCommandCheckInput,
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
      contractId:
        "00d100000000000000000000000000000000000000000000000000000000000000",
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
      contractId:
        "00d100000000000000000000000000000000000000000000000000000000000000",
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
  contractId = "00c100000000000000000000000000000000000000000000000000000000000000",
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
  operation: CantonPrivyCommandCheckInput["operation"] = "prepare",
): Promise<CantonPrivyCommandDecision> {
  return policy.check({
    operation,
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
      // Only the package-name form pins the package: the same Module:Entity under another package name is refused.
      // The package-id form is matched on Module:Entity alone, under any package id (see expectedDisclosure).
      [disclosed("#not-da:Utility.Registry.App.V0.Model.Mint:MintOffer")],
      [disclosed("Utility.Registry.App.V0.Model.Mint:MintOffer")],
      [disclosed(`${PACKAGE_ID}:MintOffer`)],
      [
        disclosed(
          MINT_OFFER,
          "00c100000000000000000000000000000000000000000000000000000000000000",
        ),
        disclosed(
          NOTE,
          "00c200000000000000000000000000000000000000000000000000000000000000",
        ),
      ],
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
  it("is asked at prepare only: at execute the commands still decide, and the hook is not called", async () => {
    const hook = vi.fn(async () => {
      throw new Error("registry unreachable");
    });
    const policy = tokenStandardPolicy({ disclosedContracts: hook });
    const caller = [disclosed(`${PACKAGE_ID}:Other.Registry:Rules`)];
    for (const operation of ["execute", "organization.execute"] as const) {
      await expect(
        check(policy, [mintAccept()], caller, operation),
      ).resolves.toEqual({ allow: true });
      await expect(
        check(policy, [noteArchive()], caller, operation),
      ).resolves.toEqual({ allow: false });
    }
    expect(hook).not.toHaveBeenCalled();
  });

  it("replaces the caller's list with the hook's, in place of the rules' templates", async () => {
    const replacement = [disclosed(NOTE, "00r1")];
    const hook = vi.fn(async () => replacement);
    const policy = tokenStandardPolicy({ disclosedContracts: hook });
    const caller = [disclosed(`${PACKAGE_ID}:Other.Registry:Rules`)];
    await expect(check(policy, [mintAccept()], caller)).resolves.toEqual({
      allow: true,
      replaceDisclosedContracts: replacement,
    });
    expect(hook).toHaveBeenCalledWith(
      caller,
      [mintAccept()],
      expect.objectContaining({
        expected: expect.arrayContaining([
          MINT_OFFER,
          ...AMULET_REGISTRY_DISCLOSURES,
        ]) as unknown,
        accepts: expect.any(Function) as unknown,
      }),
    );
    // Asked only once the commands are allowed.
    hook.mockClear();
    await expect(check(policy, [noteArchive()], caller)).resolves.toEqual({
      allow: false,
    });
    expect(hook).not.toHaveBeenCalled();
  });

  it("turns the default check off: returning the caller's list forwards it unchecked", async () => {
    const policy = tokenStandardPolicy({
      disclosedContracts: (contracts) => contracts,
    });
    const caller = [disclosed(NOTE)];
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

  it("composes with the default check: the default templates plus one more registry's", async () => {
    const OTHER_RULES = "#other-registry:Other.Registry:Rules";
    const policy = tokenStandardPolicy({
      disclosedContracts: (contracts, _commands, defaults) => {
        const extra = contracts.filter(
          (contract) => contract.templateId === OTHER_RULES,
        );
        const rest = contracts.filter(
          (contract) => contract.templateId !== OTHER_RULES,
        );
        if (!defaults.accepts(rest)) throw new Error("unexpected template");
        return [...rest, ...extra];
      },
    });
    const caller = [
      disclosed(
        MINT_OFFER,
        "00c100000000000000000000000000000000000000000000000000000000000000",
      ),
      disclosed(
        OTHER_RULES,
        "00c200000000000000000000000000000000000000000000000000000000000000",
      ),
    ];
    await expect(check(policy, [mintAccept()], caller)).resolves.toEqual({
      allow: true,
      replaceDisclosedContracts: caller,
    });
    await expect(
      check(policy, [mintAccept()], [disclosed(NOTE)]),
    ).resolves.toEqual(expect.objectContaining(REFUSED));
    // The defaults are the rules of this submission's commands: a reject expects nothing.
    await expect(
      check(policy, [mintReject()], [disclosed(MINT_OFFER)]),
    ).resolves.toEqual(expect.objectContaining(REFUSED));
    await expect(check(policy, [mintReject()], [])).resolves.toEqual({
      allow: true,
      replaceDisclosedContracts: [],
    });
  });

  it("allows the caller's list when the hook keeps the default check", async () => {
    const policy = tokenStandardPolicy({
      disclosedContracts: (contracts, _commands, defaults) => {
        if (!defaults.accepts(contracts)) throw new Error("unexpected");
        return contracts;
      },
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
      // A list, but not of disclosed contracts.
      () => [{}],
      () => [{ ...disclosed(MINT_OFFER), extra: true }],
      () => [disclosed(MINT_OFFER), 1],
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

describe("disclosed contracts, tokenStandardPolicy disclosed", () => {
  const ACME = "#acme-registry:Acme.Registry:TransferRule";
  const ACME_BY_ID = `${PACKAGE_ID}:Acme.Registry:TransferRule`;

  it("adds one more registry's templates to the registry-backed rules, in both forms", async () => {
    const policy = tokenStandardPolicy({ disclosed: [ACME] });
    for (const list of [
      [disclosed(ACME)],
      [disclosed(ACME_BY_ID)],
      // The registries the default expects stay expected.
      [disclosed(ACME_BY_ID), disclosed(MINT_OFFER)],
    ]) {
      await expect(check(policy, [mintAccept()], list)).resolves.toEqual({
        allow: true,
      });
    }
    await expect(
      check(tokenStandardPolicy(), [mintAccept()], [disclosed(ACME_BY_ID)]),
    ).resolves.toEqual(expect.objectContaining(REFUSED));
    // Any other template, and another package's by name, are still refused.
    for (const templateId of [
      NOTE,
      "#not-acme:Acme.Registry:TransferRule",
      `${PACKAGE_ID}:Acme.Registry:Other`,
    ]) {
      await expect(
        check(policy, [mintAccept()], [disclosed(templateId)]),
      ).resolves.toEqual(expect.objectContaining(REFUSED));
    }
  });

  it("changes no rule that discloses nothing, nor the app's own rules", async () => {
    const policy = tokenStandardPolicy({
      disclosed: [ACME],
      rules: [{ templateId: NOTE, choice: "Note_Archive", disclosed: [NOTE] }],
    });
    for (const command of [mintReject(), noteArchive()]) {
      await expect(
        check(policy, [command], [disclosed(ACME)]),
      ).resolves.toEqual(expect.objectContaining(REFUSED));
    }
    await expect(
      check(policy, [noteArchive()], [disclosed(NOTE)]),
    ).resolves.toEqual({ allow: true });
    expect(TOKEN_WALLET_ACTIONS["mintOffer.accept"].disclosed).not.toContain(
      ACME,
    );
  });

  it("keeps the command checks, and the guard against a rule without allows", async () => {
    expect(() =>
      tokenStandardPolicy({
        disclosed: [ACME],
        rules: [{ templateId: MINT_OFFER, choice: "MintOffer_Accept" }],
      }),
    ).toThrow(expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }));
    const malformed: Cip103Command = {
      ExerciseCommand: {
        templateId: MINT_OFFER,
        contractId: "00d1",
        choice: "MintOffer_Accept",
        choiceArgument: { extraArgs: 1 },
      },
    };
    await expect(
      check(
        tokenStandardPolicy({ disclosed: [ACME] }),
        [malformed],
        [disclosed(ACME)],
      ),
    ).resolves.toEqual({ allow: false });
  });

  it("is part of the disclosure hook's defaults", async () => {
    const seen: (readonly string[])[] = [];
    const policy = tokenStandardPolicy({
      disclosed: [ACME],
      disclosedContracts: (contracts, _commands, defaults) => {
        seen.push(defaults.expected);
        if (!defaults.accepts(contracts)) throw new Error("unexpected");
        return contracts;
      },
    });
    const list = [disclosed(ACME_BY_ID)];
    await expect(check(policy, [mintAccept()], list)).resolves.toEqual({
      allow: true,
      replaceDisclosedContracts: list,
    });
    expect(seen[0]).toContain(ACME);
    expect(seen[0]).toContain(MINT_OFFER);
  });

  it("refuses a malformed list at construction", () => {
    for (const value of [
      ACME,
      [ACME_BY_ID],
      ["Acme.Registry:TransferRule"],
      [1],
      null,
      {},
    ]) {
      expect(() => tokenStandardPolicy({ disclosed: value as never })).toThrow(
        expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }),
      );
    }
  });
});

describe("expectedDisclosure", () => {
  it("matches package-name form exactly and package-id form by Module:Entity only", () => {
    const expected = new Set([MINT_OFFER]);
    expect(expectedDisclosure(MINT_OFFER, expected)).toBe(true);
    expect(
      expectedDisclosure(
        `${PACKAGE_ID}:Utility.Registry.App.V0.Model.Mint:MintOffer`,
        expected,
      ),
    ).toBe(true);
    // The package-id form pins no package: any real package id (64 lowercase hex characters, canton-protocol's
    // parseTemplateId) with the same Module:Entity matches.
    expect(
      expectedDisclosure(
        `${"ab".repeat(32)}:Utility.Registry.App.V0.Model.Mint:MintOffer`,
        expected,
      ),
    ).toBe(true);
    for (const id of [
      undefined,
      1,
      "",
      ":Utility.Registry.App.V0.Model.Mint:MintOffer",
      // A package id is 64 lowercase hex characters: a short one is refused.
      "0123abcd:Utility.Registry.App.V0.Model.Mint:MintOffer",
      `${PACKAGE_ID}0:Utility.Registry.App.V0.Model.Mint:MintOffer`,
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
            commands: [mintAccept()],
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

describe("disclosed contracts, organization token actions", () => {
  const orgCheck = (
    policy: CantonPrivyCommandPolicy,
    disclosedContracts: readonly Cip103DisclosedContract[],
  ) =>
    policy.check({
      operation: "prepare",
      caller: undefined,
      account: { ...ACCOUNT, organization: true },
      commands: [mintAccept()],
      disclosedContracts,
      ledger: NO_LEDGER,
    });

  it("enforces the default templates, and forwards commandPolicy's disclosedContracts hook", async () => {
    const actions = cantonPrivyOrganizationTokenActions({
      "mintOffer.accept": true,
    });
    const OTHER_RULES = "#other-registry:Other.Registry:Rules";
    await expect(
      orgCheck(actions.commandPolicy(), [disclosed(OTHER_RULES)]),
    ).resolves.toEqual(expect.objectContaining(REFUSED));
    await expect(
      orgCheck(actions.commandPolicy(), [disclosed(MINT_OFFER)]),
    ).resolves.toEqual({ allow: true });
    const hook = vi.fn<CantonDisclosedContractsHook>(
      (contracts, _commands, defaults) => {
        const rest = contracts.filter(
          (contract) => contract.templateId !== OTHER_RULES,
        );
        if (!defaults.accepts(rest)) throw new Error("unexpected");
        return contracts;
      },
    );
    const withHook = actions.commandPolicy({ disclosedContracts: hook });
    const caller = [
      disclosed(
        MINT_OFFER,
        "00c100000000000000000000000000000000000000000000000000000000000000",
      ),
      disclosed(
        OTHER_RULES,
        "00c200000000000000000000000000000000000000000000000000000000000000",
      ),
    ];
    await expect(orgCheck(withHook, caller)).resolves.toEqual({
      allow: true,
      replaceDisclosedContracts: caller,
    });
    expect(hook).toHaveBeenCalledTimes(1);
    await expect(orgCheck(withHook, [disclosed(NOTE)])).resolves.toEqual(
      expect.objectContaining(REFUSED),
    );
    expect(() =>
      actions.commandPolicy({ disclosedContracts: "all" as never }),
    ).toThrow(expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }));
    // One more registry's templates need no hook.
    const withTemplates = actions.commandPolicy({ disclosed: [OTHER_RULES] });
    await expect(orgCheck(withTemplates, caller)).resolves.toEqual({
      allow: true,
    });
    await expect(orgCheck(withTemplates, [disclosed(NOTE)])).resolves.toEqual(
      expect.objectContaining(REFUSED),
    );
    expect(() =>
      actions.commandPolicy({ disclosed: ["Other:Rules" as never] }),
    ).toThrow(expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }));
  });
});

describe("assertCommandAllowed's refusal (an organization's execute)", () => {
  const ctx = (decision: CantonPrivyCommandDecision) =>
    ({
      commandPolicy: { check: async () => decision },
      ledger: NO_LEDGER,
      fail: (
        code: number,
        message: string,
        data?: Readonly<Record<string, unknown>>,
      ) => new CantonProviderError(code, message, data),
    }) as unknown as Parameters<typeof assertCommandAllowed<string>>[0];
  const input = {
    operation: "organization.execute" as const,
    caller: "session",
    account: ACCOUNT,
    organization: true,
    commands: [mintAccept()],
    disclosedContracts: [disclosed(NOTE)],
  };

  it("hands the denial's code to the refusal, so DISCLOSED_CONTRACT_REFUSED survives as backendCode", async () => {
    const refusal = vi.fn(
      (backend: { readonly backendCode?: string }) =>
        new CantonProviderError(4100, "no longer allowed", {
          category: "not-allowed",
          submitted: false,
          ...backend,
        }),
    );
    await expect(
      assertCommandAllowed(
        ctx({
          allow: false,
          code: "DISCLOSED_CONTRACT_REFUSED",
          reason: "unexpected",
        }),
        input,
        refusal,
      ),
    ).rejects.toMatchObject({
      code: 4100,
      data: {
        category: "not-allowed",
        submitted: false,
        backendCode: "DISCLOSED_CONTRACT_REFUSED",
      },
    });
    // A denial without a known code adds none.
    await expect(
      assertCommandAllowed(ctx({ allow: false }), input, refusal),
    ).rejects.toMatchObject({
      data: { category: "not-allowed", submitted: false },
    });
    expect(refusal.mock.calls.map(([backend]) => backend)).toEqual([
      { backendCode: "DISCLOSED_CONTRACT_REFUSED" },
      {},
    ]);
  });
});
