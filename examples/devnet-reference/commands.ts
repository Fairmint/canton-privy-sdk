/**
 * Builds the page's CC commands with DA's wallet-sdk (`sdk.amulet.tap`, `sdk.token.v1.transfer.*`): reads and registry
 * calls only, never a signature or a submission. The browser submits each command through its own CIP-0103 provider, so
 * the user's Privy wallet signs it after the user approved it. The builder is wallet-sdk's in both wirings; the
 * `LEDGER_CLIENT` flag changes only the transport the Privy server prepares and executes through.
 */
import { AuthTokenProvider } from "@canton-network/core-wallet-auth";
import { LedgerProvider, SDK } from "@canton-network/wallet-sdk";

import type { ReferenceEnv } from "./env.js";
import { DEVNET_TAP_DISCLOSURES } from "./policy.js";

/** One command and its disclosed contracts, in the shape CIP-0103's `prepareExecuteAndWait` takes. */
export interface BuiltCommand {
  readonly commands: readonly [Record<string, unknown>];
  readonly disclosedContracts: readonly Record<string, unknown>[];
}

/** A pending transfer instruction the party may accept. */
export interface PendingTransfer {
  readonly contractId: string;
}

export interface CommandBuilder {
  tap(partyId: string, amount: string): Promise<BuiltCommand>;
  transfer(input: {
    readonly sender: string;
    readonly recipient: string;
    readonly amount: string;
  }): Promise<BuiltCommand>;
  pending(partyId: string): Promise<readonly PendingTransfer[]>;
  accept(transferInstructionCid: string): Promise<BuiltCommand>;
}

/** Amulet's instrument id in the token standard. */
const AMULET_INSTRUMENT_ID = "Amulet";
/**
 * Scan answers AmuletRules with its package-ID template id. The policy matches package-name references only (a package
 * ID could name another vetted version), so the tap names the template by its package name, which the participant
 * resolves to the vetted version.
 */
const AMULET_RULES_TEMPLATE = "#splice-amulet:Splice.AmuletRules:AmuletRules";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** `Module:Entity` of the tap's disclosures: Scan answers them with package-ID template ids. */
const TAP_DISCLOSED_ENTITIES: ReadonlySet<string> = new Set(
  DEVNET_TAP_DISCLOSURES.map((reference) =>
    reference.slice(reference.indexOf(":") + 1),
  ),
);

/** Whether a disclosed contract is one the tap needs (`DEVNET_TAP_DISCLOSURES`), by `Module:Entity`. */
export function isTapDisclosure(contract: Record<string, unknown>): boolean {
  const templateId = contract["templateId"];
  if (typeof templateId !== "string") return false;
  return TAP_DISCLOSED_ENTITIES.has(
    templateId.slice(templateId.indexOf(":") + 1),
  );
}

function built(
  prepared: readonly [unknown, readonly unknown[]],
  rename?: (exercise: Record<string, unknown>) => Record<string, unknown>,
  keep: (contract: Record<string, unknown>) => boolean = () => true,
): BuiltCommand {
  const [command, disclosedContracts] = prepared;
  if (!isRecord(command)) throw new Error("wallet-sdk built no command.");
  const exercise = command["ExerciseCommand"];
  const final =
    rename !== undefined && isRecord(exercise)
      ? { ExerciseCommand: rename(exercise) }
      : command;
  return {
    commands: [final],
    disclosedContracts: disclosedContracts.filter(isRecord).filter(keep),
  };
}

export function createCommandBuilder(env: ReferenceEnv): CommandBuilder {
  const accessTokenProvider = new AuthTokenProvider(env.ledgerAuth);
  const create = () =>
    SDK.create({
      ledgerProvider: new LedgerProvider({
        baseUrl: env.ledgerApiUrl,
        accessTokenProvider,
      }),
      ...(env.synchronizerId !== undefined
        ? { synchronizerId: env.synchronizerId }
        : {}),
      amulet: {
        scanApiUrl: env.scanApiUrl,
        registryUrl: env.registryUrl,
        auth: env.ledgerAuth,
        registryAuth: "none",
        ...(env.validatorApiUrl !== undefined
          ? { validatorUrl: env.validatorApiUrl }
          : {}),
      },
      token: {
        registries: [env.registryUrl],
        auth: env.ledgerAuth,
        registryAuth: "none",
      },
    });
  let sdk: ReturnType<typeof create> | null = null;
  const ready = () => {
    // Created on first use; a failed creation (registry or scan unreachable) is retried on the next call.
    sdk ??= create().catch((error: unknown) => {
      sdk = null;
      throw error;
    });
    return sdk;
  };

  return {
    async tap(partyId, amount) {
      const prepared = await (await ready()).amulet.tap(partyId, amount);
      // wallet-sdk discloses the registry's transfer-factory choice context (the factory, its config state and more);
      // the tap needs the AmuletRules and the open round only, which is all the policy's tap rule lets it disclose.
      return built(
        prepared,
        (exercise) => ({ ...exercise, templateId: AMULET_RULES_TEMPLATE }),
        isTapDisclosure,
      );
    },
    async transfer({ sender, recipient, amount }) {
      return built(
        await (
          await ready()
        ).token.v1.transfer.create({
          sender,
          recipient,
          amount,
          instrumentId: AMULET_INSTRUMENT_ID,
          registryUrl: env.registryUrl,
        }),
      );
    },
    async pending(partyId) {
      const contracts = await (
        await ready()
      ).token.v1.transfer.pending(partyId);
      return contracts.map((contract) => ({ contractId: contract.contractId }));
    },
    async accept(transferInstructionCid) {
      return built(
        await (
          await ready()
        ).token.v1.transfer.accept({
          transferInstructionCid,
          registryUrl: env.registryUrl,
        }),
      );
    },
  };
}
