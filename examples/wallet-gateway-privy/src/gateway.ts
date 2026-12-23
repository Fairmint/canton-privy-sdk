/**
 * The page's connection to the Wallet Gateway: dapp-sdk with the Gateway as its only wallet, and DA's wallet-sdk to
 * build the Canton Coin commands. wallet-sdk reads the ledger through the Gateway and never signs or submits here.
 */
import {
  DappSDK,
  RemoteAdapter,
  type PrepareExecuteParams,
  type Wallet,
} from "@canton-network/dapp-sdk";
import { SDK } from "@canton-network/wallet-sdk";

import { NOTE_TEMPLATE } from "../../daml/note-policy.js";
import { outcomeUnknown } from "./outcome";

export const GATEWAY_URL =
  import.meta.env.VITE_GATEWAY_URL ?? "http://localhost:3030/api/v0/dapp";

/** The page's own origin: Vite's dev server proxies /registry and /api/scan (vite.config.ts). */
const REGISTRY_URL = window.location.origin;

const dapp = new DappSDK();
const ready = dapp.init({
  defaultAdapters: [
    new RemoteAdapter({ name: "Wallet Gateway", rpcUrl: GATEWAY_URL }),
  ],
  skipPicker: true,
});

/** Opens the Gateway's login, unless the page still has a session. Returns the user's parties, the primary one first. */
export async function connect(): Promise<readonly Wallet[]> {
  await ready;
  if (!(await dapp.isConnected()).isConnected) await dapp.connect();
  const wallets = await dapp.listAccounts();
  return wallets
    .filter((wallet) => wallet.status === "allocated" && !wallet.disabled)
    .sort((a, b) => Number(b.primary) - Number(a.primary));
}

async function walletSdk() {
  const ledgerProvider = dapp.getConnectedProvider();
  const token = (await dapp.status()).session?.accessToken;
  if (!ledgerProvider || token === undefined) throw new Error("Not connected.");
  // wallet-sdk wants a token for Scan, which is public. vite.config.ts drops it: Scan must not see the participant's.
  const auth = { method: "static", token } as const;
  return SDK.create({
    ledgerProvider,
    token: { registries: [REGISTRY_URL], auth, registryAuth: "none" },
    amulet: {
      registryUrl: REGISTRY_URL,
      scanApiUrl: `${window.location.origin}/api/scan`,
      auth,
      registryAuth: "none",
    },
  });
}

/** Test Canton Coin for the party. Only DevNet and LocalNet have this choice. */
export async function tapSubmission(
  partyId: string,
  amount: string,
): Promise<PrepareExecuteParams> {
  const [command, disclosedContracts] = await (
    await walletSdk()
  ).amulet.tap(partyId, amount);
  return { commands: [command], disclosedContracts };
}

/** The transfer command and the contracts it discloses, from the token registry. */
export async function transferSubmission(input: {
  readonly sender: string;
  readonly recipient: string;
  readonly amount: string;
}): Promise<PrepareExecuteParams> {
  const [command, disclosedContracts] = await (
    await walletSdk()
  ).token.v1.transfer.create({
    ...input,
    instrumentId: "Amulet",
    registryUrl: REGISTRY_URL,
  });
  return { commands: [command], disclosedContracts };
}

/** The contract ID of the party's newest active note (examples/daml), or null. */
export async function newestNote(partyId: string): Promise<string | null> {
  const notes = await (
    await walletSdk()
  ).ledger.acsReader.raw.readJsContracts({
    parties: [partyId],
    filterByParty: true,
    templateIds: [NOTE_TEMPLATE],
  });
  return notes.sort((a, b) => b.offset - a.offset)[0]?.contractId ?? null;
}

/**
 * The Gateway prepares, asks the user in its own window, signs with the Privy key and executes. Returns the update ID,
 * or says that the outcome is unknown when the transaction may still run.
 */
export async function submit(
  partyId: string,
  submission: PrepareExecuteParams,
): Promise<string> {
  try {
    const { tx } = await dapp.prepareExecuteAndWait({
      ...submission,
      actAs: [partyId],
    });
    return tx.payload.updateId;
  } catch (error) {
    const unknown = outcomeUnknown(error);
    if (unknown === null) throw error;
    return unknown;
  }
}
