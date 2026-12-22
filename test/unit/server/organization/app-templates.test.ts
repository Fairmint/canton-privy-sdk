/**
 * An organization with token actions and the app's own templates: the wrapper of `cantonPrivyOrganizationTokenActions`
 * that docs/organizations.md ("Raw transactions") shows, end to end over the fake Privy. Keep the two the same.
 */
import { describe, expect, it } from "vitest";

import type { Cip103Command } from "../../../../src/index.js";
import {
  allowChoices,
  cantonPrivyOrganizationTokenActions,
  tokenStandardPolicy,
  type CantonPrivyCommandPolicy,
  type CantonPrivyOrganizationTransactionTicket,
  type CantonRule,
  type PrivyServerWalletPolicy,
} from "../../../../src/server.js";
import {
  ALICE,
  BOB,
  HOUR,
  JWTS,
  setup,
  type Auth,
  type OrganizationEnv,
} from "../../../support/privy-organization.js";

const BOND = "#acme:Acme.Bond:Bond";

// ---- The documented example ----

const ORG_ACTIONS = cantonPrivyOrganizationTokenActions({ transfer: true });

// The app's own commands the organization may sign, each with its argument check.
const APP_RULES: readonly CantonRule[] = [
  {
    templateId: "#acme:Acme.Bond:Bond",
    choice: "Bond_Redeem",
    allows: ({ account, argument }) =>
      (argument as { holder?: unknown }).holder === account.partyId,
  },
];
const appPolicy = allowChoices(APP_RULES);
const appTemplates = new Set<unknown>(APP_RULES.map((rule) => rule.templateId));

/** Whether every command is one of the app's own templates. A submission that mixes in a token command is not. */
function onlyAppCommands(commands: readonly Cip103Command[]): boolean {
  return commands.every((command) => {
    const [body, ...more] = Object.values(command);
    return more.length === 0 && appTemplates.has(body?.["templateId"]);
  });
}

const tokenPolicy = ORG_ACTIONS.commandPolicy<Auth>({
  personal: tokenStandardPolicy(), // the app's personal accounts, when it has any
});

/** `policy.commands`: the rules above judge the organization's app commands, the helper judges the rest. */
const commands: CantonPrivyCommandPolicy<Auth> = {
  check: (input) =>
    input.account.organization === true && onlyAppCommands(input.commands)
      ? appPolicy.check(input)
      : tokenPolicy.check(input),
};

/** The organization wallet's `policy`: the helper's, plus the app's templates for the organization's own party. */
function walletPolicy(
  input: Parameters<typeof ORG_ACTIONS.walletPolicy>[0],
): PrivyServerWalletPolicy {
  const tokens = ORG_ACTIONS.walletPolicy(input);
  return {
    ...tokens,
    authorize: async (intent, options) =>
      intent.kind === "transaction" &&
      input.partyId !== null &&
      intent.partyId === input.partyId &&
      (intent.packageIdSelectionPreference ?? []).length === 0 &&
      onlyAppCommands(intent.commands)
        ? { allow: true, decisionId: crypto.randomUUID() }
        : tokens.authorize(intent, options),
  };
}

// ---- Its tests ----

const redeem = (holder: string, choice = "Bond_Redeem"): Cip103Command => ({
  ExerciseCommand: {
    templateId: BOND,
    contractId:
      "00b100000000000000000000000000000000000000000000000000000000000000",
    choice,
    choiceArgument: { holder },
  },
});

const lockRelease: Cip103Command = {
  ExerciseCommand: {
    templateId: "#splice-amulet:Splice.Amulet:LockedAmulet",
    contractId:
      "00c100000000000000000000000000000000000000000000000000000000000000",
    choice: "LockedAmulet_OwnerExpireLockV2",
    choiceArgument: {},
  },
};

async function setupBonds() {
  const env = await setup({
    commands,
    policy: (partyId) =>
      walletPolicy({
        id: "acme-v1",
        privyPolicyIds: ["policy-1"],
        partyHint: "acme",
        partyId,
      }),
    resolveAccount: async (_auth, claimed) => ({
      ...claimed,
      organization: true,
    }),
  });
  const org = env.server.organization({
    wallet: env.spec,
    partyId: env.partyId,
    actions: ORG_ACTIONS.actions,
    auth: { userId: ALICE },
  });
  const propose = (list: readonly Cip103Command[]) =>
    org.propose({
      kind: "transaction",
      submission: { commands: list as [Cip103Command] },
      ttlMs: HOUR,
    }) as Promise<CantonPrivyOrganizationTransactionTicket>;
  return { env, org, propose };
}

const authorize = (
  env: OrganizationEnv,
  list: readonly Cip103Command[],
  overrides: object = {},
) =>
  env.policy.authorize(
    {
      kind: "transaction",
      partyId: env.partyId,
      commandId: "cmd-1",
      commands: list as [Cip103Command],
      disclosedContracts: [],
      prepared: {} as never,
      ...overrides,
    },
    {},
  );

describe("an organization's own templates next to cantonPrivyOrganizationTokenActions", () => {
  it("proposes, approves and executes the app's own command", async () => {
    const { env, org, propose } = await setupBonds();
    const ticket = await propose([redeem(env.partyId)]);
    await org.approve(ticket, { userId: ALICE, jwt: JWTS[ALICE] as string });
    await expect(
      org.approve(ticket, { userId: BOB, jwt: JWTS[BOB] as string }),
    ).resolves.toMatchObject({ state: "executed", kind: "transaction" });
    expect(env.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("refuses an unlisted choice, and another holder before Privy is asked", async () => {
    const { env, propose } = await setupBonds();
    for (const list of [
      [redeem(env.partyId, "Bond_Transfer")],
      [redeem("bob::1220aa")],
      // One bad command refuses the whole submission.
      [redeem(env.partyId), redeem("bob::1220aa")],
    ]) {
      await expect(propose(list)).rejects.toMatchObject({
        code: "POLICY_DENIED",
      });
    }
    expect(env.privy.intents.size).toBe(0);
  });

  it("leaves everything else to the helper: another party, a package preference, a mix, a personal account", async () => {
    const { env } = await setupBonds();
    await expect(authorize(env, [redeem(env.partyId)])).resolves.toMatchObject({
      allow: true,
    });
    for (const [list, overrides] of [
      [[redeem(env.partyId)], { partyId: "other::1220aa" }],
      [[redeem(env.partyId)], { packageIdSelectionPreference: ["ab"] }],
      [[redeem(env.partyId), lockRelease], {}],
      [[lockRelease], {}],
    ] as const) {
      await expect(authorize(env, list, overrides)).resolves.toMatchObject({
        allow: false,
      });
    }
    const check = (list: readonly Cip103Command[], organization: boolean) =>
      commands.check({
        operation: "prepare",
        caller: { userId: ALICE },
        account: { partyId: env.partyId, publicKeyDer: "unused", organization },
        commands: list,
        disclosedContracts: [],
        ledger: env.ledger,
      } as never);
    await expect(check([redeem(env.partyId)], true)).resolves.toEqual({
      allow: true,
    });
    await expect(
      check([redeem(env.partyId), lockRelease], true),
    ).resolves.toMatchObject({ allow: false });
    // The app's templates are the organization's: a personal account's go to `personal`, which refuses them.
    await expect(check([redeem(env.partyId)], false)).resolves.toMatchObject({
      allow: false,
    });
  });
});
