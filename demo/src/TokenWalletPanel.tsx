import { useCallback, useEffect, useState } from "react";

import type { Cip103Provider } from "@fairmint/canton-privy-sdk/browser";

import {
  SDK_LABELS,
  type DemoTokenWallet,
  type OwnershipVerdict,
  type SdkId,
  type TokenWalletSnapshot,
} from "../integrations/tokenWallet.js";
import { SIM_ALICE } from "../server/simulatedRegistry.js";
import type { DemoBackend } from "./backend";
import { describeError } from "./errors";
import { loadTokenWallet } from "./integrations";
import type { RunAction } from "./ProviderPanel";

const SDK_SUMMARY: Readonly<Record<SdkId, string>> = {
  "node-sdk":
    "createWallet({ provider, partyId, network, registry }) runs in the page: it reads holdings and offers through the provider's ledgerApi and submits through prepareExecuteAndWait.",
  "wallet-sdk":
    "The app server reads the participant and builds each command with DA's wallet-sdk; the page submits it through the provider's prepareExecuteAndWait.",
};

/**
 * The token wallet of the selected SDK path over the CIP-0103 provider, against the simulated registry. Pure UI: the
 * path's code is in `integrations/<sdk>/`. Every write goes through the provider, so through the approval dialog.
 */
export function TokenWalletPanel({
  backend,
  busy,
  connecting,
  partyId,
  provider,
  run,
  sdk,
}: {
  readonly backend: DemoBackend;
  readonly busy: boolean;
  /** The party exists and the provider is being (re)built. */
  readonly connecting: boolean;
  readonly partyId: string | null;
  readonly provider: Cip103Provider | null;
  readonly run: RunAction;
  readonly sdk: SdkId;
}) {
  const [wallet, setWallet] = useState<DemoTokenWallet | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [state, setState] = useState<TokenWalletSnapshot | null>(null);
  const [verdict, setVerdict] = useState<OwnershipVerdict | null>(null);
  /** The static build runs each path's app server in the page: say who checked the proof. */
  const checkedBy = backend.simulated ? "page" : "server";
  const [amount, setAmount] = useState("10");
  const ready = wallet !== null && partyId !== null && !busy;
  const { generation } = backend;

  // The path's wallet, rebuilt for each SDK, provider, party and reset. A rebuild or reset ends the old wallet:
  // `isActive` refuses its in-flight writes.
  useEffect(() => {
    setWallet(null);
    setState(null);
    setVerdict(null);
    setLoadError(null);
    if (!provider || !partyId) return;
    let live = true;
    void (async () => {
      try {
        const built = await loadTokenWallet(sdk, {
          backend,
          provider,
          partyId,
          isActive: () => live && generation === backend.generation,
        });
        if (!live) return;
        setWallet(built);
        const loaded = await built.load();
        // A faucet or refresh may already have installed a newer snapshot: never overwrite it with this one.
        if (live) setState((current) => current ?? loaded);
      } catch (cause) {
        if (live) setLoadError(describeError(cause));
      }
    })();
    return () => {
      live = false;
    };
  }, [sdk, provider, partyId, backend, generation]);

  /** Run an action, then read one fresh snapshot whatever its outcome, while still busy. */
  const act = useCallback(
    async <T,>(
      label: string,
      action: () => Promise<T>,
      detail?: (value: T) => string,
    ) => {
      if (!wallet) return undefined;
      return run(
        label,
        async () => {
          try {
            return await action();
          } finally {
            try {
              setState(await wallet.load());
            } catch {
              // A failed refresh keeps the last snapshot; the action's own error is shown.
            }
          }
        },
        detail,
      );
    },
    [run, wallet],
  );

  const label = SDK_LABELS[sdk];
  const updated = (result: { readonly updateId: string }) => result.updateId;

  return (
    <section className={`panel action-panel ${ready ? "" : "panel-muted"}`}>
      <div className="panel-heading">
        <span className="section-number">03</span>
        <div>
          <h2>A token wallet with {label}</h2>
          <p>
            {SDK_SUMMARY[sdk]} The registry here is a simulated stand-in for
            DA&apos;s Utility Registry. The code is in the integrator code panel
            below.
          </p>
        </div>
      </div>
      {loadError ? (
        <div className="empty-callout">
          The {label} wallet failed to load: {loadError}
        </div>
      ) : !wallet ? (
        <div className="empty-callout">
          {connecting || (provider && partyId)
            ? `Connecting the ${label} wallet for your party…`
            : "Create a party first: the wallet acts as it."}
        </div>
      ) : null}

      <div className="wallet-summary">
        <div>
          <span>Unlocked</span>
          <strong>{`${trimAmount(state?.unlocked ?? "0")} DEMO`}</strong>
        </div>
        <div>
          <span>Holdings</span>
          <strong>{state?.holdings ?? 0}</strong>
        </div>
        <div>
          <span>Mint offers</span>
          <strong>{state?.mintOffers.length ?? 0}</strong>
        </div>
        <div>
          <span>Transfer offers</span>
          <strong>
            {(state?.incoming.length ?? 0) + (state?.outgoing.length ?? 0)}
          </strong>
        </div>
        <button
          className="button button-ghost"
          disabled={!ready}
          onClick={() =>
            void run(
              "Refresh",
              async () => {
                const loaded = await wallet!.load();
                setState(loaded);
                return loaded;
              },
              (loaded) => `${String(loaded.holdings)} holdings`,
            )
          }
          type="button"
        >
          Refresh
        </button>
      </div>

      <h3 className="wallet-step">Prove ownership</h3>
      <p className="quiet-copy">
        The wallet signs the app server&apos;s single-use challenge (a{" "}
        <code>signMessage</code>, through the approval dialog), and{" "}
        {sdk === "node-sdk"
          ? backend.simulated
            ? "a stand-in in the page checks it (simulation: node-sdk's challenger is Node-only by design; a real app verifies on its server)."
            : "the server verifies it with node-sdk's challenger (createWalletOwnershipChallenger)."
          : "the app server verifies it by hand (wallet-sdk has no ownership proof)."}
        {sdk === "node-sdk"
          ? " node-sdk's message names a DA network, so it reads canton:devnet here: a label, not a sign that this party is on DevNet."
          : null}
      </p>
      <button
        className="button button-secondary"
        disabled={!ready}
        onClick={() =>
          void run(
            "Ownership proof",
            async () => {
              const result = await wallet!.proveOwnership();
              setVerdict(result);
              return result;
            },
            (result) =>
              result.verified
                ? `verified by the ${checkedBy}`
                : `not verified: ${result.reason}`,
          )
        }
        type="button"
      >
        Prove ownership
      </button>
      {verdict ? (
        <div className="call-output">
          <span>
            Verdict:{" "}
            {verdict.verified
              ? `verified by the ${checkedBy}`
              : `${verdict.reason} (checked by the ${checkedBy}): ${verdict.message}`}
          </span>
        </div>
      ) : null}

      <h3 className="wallet-step">Mint offers</h3>
      <div className="faucet-row">
        <button
          className="button button-ghost"
          disabled={!ready}
          onClick={() => {
            if (!partyId) return;
            void act(
              "Faucet: mint offer",
              () => backend.faucetMintOffer(partyId, 100),
              () => "the simulated registrar offered 100 DEMO",
            );
          }}
          type="button"
        >
          Simulated registrar offers me 100 DEMO
        </button>
        <small>
          The simulated registrar acts here, outside CIP-0103, not your wallet.
        </small>
      </div>
      <OfferList
        disabled={!ready}
        empty="No mint offers."
        items={(state?.mintOffers ?? []).map((offer) => ({
          id: offer.contractId,
          text: `${trimAmount(offer.amount)} DEMO from the registrar`,
          actions: [
            {
              label: "Accept",
              onClick: () =>
                void act(
                  "Accept mint offer",
                  () => wallet!.acceptMintOffer(offer.contractId),
                  updated,
                ),
            },
          ],
        }))}
      />

      <h3 className="wallet-step">Send to alice</h3>
      <div className="transfer-row">
        <label className="field compact">
          <span>Amount</span>
          <input
            disabled={!ready}
            inputMode="decimal"
            onChange={(event) => setAmount(event.target.value)}
            value={amount}
          />
        </label>
        <button
          className="button button-primary"
          disabled={!ready}
          onClick={() =>
            void act(
              "Transfer",
              () =>
                wallet!.sendTransfer({
                  receiver: SIM_ALICE,
                  amount,
                  memo: "Sent from the Canton + Privy playground",
                }),
              (result) => `${result.detail}: ${result.updateId}`,
            )
          }
          type="button"
        >
          Transfer {amount || "?"} DEMO to alice
        </button>
      </div>
      <p className="quiet-copy">
        Alice has no preapproval, so the tokens wait in a transfer offer until
        she accepts, or you withdraw it.
      </p>
      <OfferList
        disabled={!ready}
        empty="No outgoing offers."
        items={(state?.outgoing ?? []).map((offer) => ({
          id: offer.contractId,
          text: `${trimAmount(offer.amount)} DEMO to alice${offer.memo ? ` — “${offer.memo}”` : ""}`,
          actions: [
            {
              label: "Withdraw",
              onClick: () =>
                void act(
                  "Withdraw transfer",
                  () => wallet!.withdrawTransfer(offer.contractId),
                  updated,
                ),
            },
          ],
        }))}
      />

      <h3 className="wallet-step">Incoming transfers</h3>
      <div className="faucet-row">
        <button
          className="button button-ghost"
          disabled={!ready}
          onClick={() => {
            if (!partyId) return;
            void act(
              "Faucet: incoming transfer",
              () => backend.faucetIncomingTransfer(partyId, 5),
              () => "simulated alice offered 5 DEMO",
            );
          }}
          type="button"
        >
          alice sends me 5 DEMO
        </button>
        <small>
          Simulated alice acts here, outside CIP-0103, not your wallet.
        </small>
      </div>
      <OfferList
        disabled={!ready}
        empty="No incoming offers."
        items={(state?.incoming ?? []).map((offer) => ({
          id: offer.contractId,
          text: `${trimAmount(offer.amount)} DEMO from alice`,
          actions: [
            {
              label: "Accept",
              onClick: () =>
                void act(
                  "Accept transfer",
                  () => wallet!.acceptTransfer(offer.contractId),
                  updated,
                ),
            },
            {
              label: "Reject",
              onClick: () =>
                void act(
                  "Reject transfer",
                  () => wallet!.rejectTransfer(offer.contractId),
                  updated,
                ),
            },
          ],
        }))}
      />
    </section>
  );
}

function OfferList({
  disabled,
  empty,
  items,
}: {
  readonly disabled: boolean;
  readonly empty: string;
  readonly items: readonly {
    readonly id: string;
    readonly text: string;
    readonly actions: readonly {
      readonly label: string;
      readonly onClick: () => void;
    }[];
  }[];
}) {
  if (items.length === 0) return <p className="quiet-copy">{empty}</p>;
  return (
    <ul className="offer-list">
      {items.map((item) => (
        <li key={item.id}>
          <div>
            <strong>{item.text}</strong>
            <code>{item.id}</code>
          </div>
          <div className="offer-actions">
            {item.actions.map((action) => (
              <button
                className="button button-secondary"
                disabled={disabled}
                key={action.label}
                onClick={action.onClick}
                type="button"
              >
                {action.label}
              </button>
            ))}
          </div>
        </li>
      ))}
    </ul>
  );
}

/** `100.0000000000` → `100`. */
function trimAmount(amount: string): string {
  return amount.includes(".")
    ? amount.replace(/0+$/u, "").replace(/\.$/u, "")
    : amount;
}
