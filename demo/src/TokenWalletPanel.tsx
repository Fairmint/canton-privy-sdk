import { useCallback, useEffect, useState } from "react";

import type { CantonPrivyCip103Provider } from "@fairmint/canton-privy-sdk/browser";
import {
  proveWalletOwnership,
  type TransferPlan,
  type Wallet,
  type WalletOwnershipProof,
  type WalletState,
} from "@fairmint/canton-node-sdk/wallets";

import type { OwnershipVerdict } from "../server/ownershipChallenges.js";
import { SIM_ALICE, SIM_INSTRUMENT } from "../server/simulatedRegistry.js";
import type { DemoBackend } from "./backend";
import type { RunAction } from "./ProviderPanel";

interface OwnershipResult {
  readonly proof: WalletOwnershipProof;
  readonly verdict: OwnershipVerdict;
}

/**
 * node-sdk's `createWallet` over the CIP-0103 provider: the token wallet an integrator builds, here against the
 * simulated registry. Every write goes through the provider, so through the selected approval mode.
 */
export function TokenWalletPanel({
  backend,
  busy,
  connecting,
  partyId,
  provider,
  run,
  wallet,
}: {
  readonly backend: DemoBackend;
  readonly busy: boolean;
  /** The party exists and the token wallet is being (re)built, e.g. after an approval-mode change. */
  readonly connecting: boolean;
  readonly partyId: string | null;
  readonly provider: CantonPrivyCip103Provider | null;
  readonly run: RunAction;
  readonly wallet: Wallet | null;
}) {
  const [state, setState] = useState<WalletState | null>(null);
  const [ownership, setOwnership] = useState<OwnershipResult | null>(null);
  const [amount, setAmount] = useState("10");
  const [preview, setPreview] = useState<TransferPlan | null>(null);
  const ready = wallet !== null && partyId !== null && !busy;

  useEffect(() => {
    setState(null);
    setOwnership(null);
    setPreview(null);
    if (!wallet) return;
    let cancelled = false;
    void wallet.loadState().then(
      (loaded) => {
        // A faucet or refresh may already have installed a newer snapshot: never overwrite it with this one.
        if (!cancelled) setState((current) => current ?? loaded);
      },
      () => undefined,
    );
    return () => {
      cancelled = true;
    };
  }, [wallet]);

  /** Run an action, then read one fresh snapshot (`loadState`) whatever its outcome, while still busy. */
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
              setState(await wallet.loadState());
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

  const transferRequest = {
    receiver: SIM_ALICE,
    instrumentId: SIM_INSTRUMENT,
    amount,
    memo: "Sent from the Canton + Privy demo",
  };
  const balance = state?.balances[0];

  return (
    <section className={`panel action-panel ${ready ? "" : "panel-muted"}`}>
      <div className="panel-heading">
        <span className="section-number">03</span>
        <div>
          <h2>A token wallet: node-sdk createWallet</h2>
          <p>
            <code>
              createWallet({"{"} provider, partyId, network, registry {"}"})
            </code>{" "}
            reads holdings and offers through <code>ledgerApi</code> and submits
            through <code>prepareExecuteAndWait</code>. The registry here is a
            simulated stand-in for DA&apos;s Utility Registry.
          </p>
        </div>
      </div>
      {!wallet ? (
        <div className="empty-callout">
          {connecting
            ? "Connecting the token wallet for your party…"
            : "Create a party first: the wallet acts as it."}
        </div>
      ) : null}

      <div className="wallet-summary">
        <div>
          <span>Unlocked</span>
          <strong>
            {balance ? `${trimAmount(balance.unlocked)} DEMO` : "0 DEMO"}
          </strong>
        </div>
        <div>
          <span>Holdings</span>
          <strong>{state?.holdings.length ?? 0}</strong>
        </div>
        <div>
          <span>Mint offers</span>
          <strong>{state?.mintOffers.length ?? 0}</strong>
        </div>
        <div>
          <span>Transfer offers</span>
          <strong>
            {(state?.transferOffers.incoming.length ?? 0) +
              (state?.transferOffers.outgoing.length ?? 0)}
          </strong>
        </div>
        <button
          className="button button-ghost"
          disabled={!ready}
          onClick={() =>
            void run(
              "loadState",
              async () => {
                const loaded = await wallet!.loadState();
                setState(loaded);
                return loaded;
              },
              (loaded) =>
                `one snapshot at offset ${String(loaded.offset)}: ${String(loaded.holdings.length)} holdings`,
            )
          }
          type="button"
        >
          loadState()
        </button>
      </div>

      <h3 className="wallet-step">Prove ownership</h3>
      <p className="quiet-copy">
        <code>
          proveWalletOwnership(provider, {"{"} challenge {"}"})
        </code>{" "}
        signs the server&apos;s single-use challenge (a <code>message</code>{" "}
        intent, through the approval mode);{" "}
        {backend.simulated
          ? "verified in the page (simulation — a real app verifies on its server with verifyWalletOwnership)."
          : "the local server verifies it with node-sdk's verifyWalletOwnership."}
      </p>
      <button
        className="button button-secondary"
        disabled={!ready || !provider}
        onClick={() => {
          if (!provider || !partyId) return;
          void run(
            "Ownership proof",
            async () => {
              const challenge = await backend.ownershipChallenge(partyId);
              const proof = await proveWalletOwnership(
                { provider, partyId, network: wallet?.network ?? "devnet" },
                { challenge },
              );
              const verdict = await backend.verifyOwnership(proof, challenge);
              setOwnership({ proof, verdict });
              return verdict;
            },
            (verdict) =>
              verdict.verified
                ? `verified by the ${verdict.verifiedBy}`
                : `not verified: ${verdict.reason}`,
          );
        }}
        type="button"
      >
        Prove ownership
      </button>
      {ownership ? (
        <div className="call-output">
          <span>
            Verdict:{" "}
            {ownership.verdict.verified
              ? `verified (${ownership.verdict.verifiedBy})`
              : `${ownership.verdict.reason}: ${ownership.verdict.message}`}
          </span>
          <pre>{ownership.proof.message}</pre>
          <span>Signature</span>
          <pre>{ownership.proof.signature}</pre>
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
          The simulated registrar acts here — outside CIP-0103, not your wallet.
        </small>
      </div>
      <OfferList
        empty="No mint offers. listMintOffers() returns []."
        items={(state?.mintOffers ?? []).map((offer) => ({
          id: offer.contractId,
          text: `${trimAmount(offer.amount)} ${offer.instrumentId.id} from the registrar`,
          actions: [
            {
              label: "Accept",
              onClick: () =>
                void act("acceptMintOffer", () =>
                  wallet!.acceptMintOffer(offer.contractId),
                ),
            },
          ],
        }))}
        disabled={!ready}
      />

      <h3 className="wallet-step">Send to alice</h3>
      <div className="transfer-row">
        <label className="field compact">
          <span>Amount</span>
          <input
            disabled={!ready}
            inputMode="decimal"
            onChange={(event) => {
              setAmount(event.target.value);
              setPreview(null);
            }}
            value={amount}
          />
        </label>
        <button
          className="button button-secondary"
          disabled={!ready}
          onClick={() =>
            void run(
              "planTransfer",
              async () => {
                const plan = await wallet!.planTransfer(transferRequest);
                setPreview(plan);
                return plan;
              },
              (plan) => `the registry would make an ${plan.kind}`,
            )
          }
          type="button"
        >
          planTransfer
        </button>
        <button
          className="button button-primary"
          disabled={!ready}
          onClick={() =>
            void act(
              "transfer",
              async () => {
                // The confirmed plan when there is one (submit refuses it if the registry now answers another kind).
                const plan =
                  preview ?? (await wallet!.planTransfer(transferRequest));
                setPreview(null);
                return plan.submit();
              },
              (result) => `${result.kind} ${result.updateId}`,
            )
          }
          type="button"
        >
          Transfer {amount || "?"} DEMO to alice
        </button>
      </div>
      {preview ? (
        <p className="quiet-copy">
          Plan: the registry would make an <strong>{preview.kind}</strong>{" "}
          (alice has no preapproval), so the tokens wait in a transfer offer
          until she accepts, or you withdraw it.
        </p>
      ) : null}
      <OfferList
        empty="No outgoing offers."
        items={(state?.transferOffers.outgoing ?? []).map((offer) => ({
          id: offer.contractId,
          text: `${trimAmount(offer.amount)} ${offer.instrumentId.id} to alice${offer.memo ? ` — “${offer.memo}”` : ""}`,
          actions: [
            {
              label: "Withdraw",
              onClick: () =>
                void act("withdrawTransferOffer", () =>
                  wallet!.withdrawTransferOffer(offer.contractId),
                ),
            },
          ],
        }))}
        disabled={!ready}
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
          Simulated alice acts here — outside CIP-0103, not your wallet.
        </small>
      </div>
      <OfferList
        empty="No incoming offers."
        items={(state?.transferOffers.incoming ?? []).map((offer) => ({
          id: offer.contractId,
          text: `${trimAmount(offer.amount)} ${offer.instrumentId.id} from alice${offer.memo ? ` — “${offer.memo}”` : ""}`,
          actions: [
            {
              label: "Accept",
              onClick: () =>
                void act("acceptTransferOffer", () =>
                  wallet!.acceptTransferOffer(offer.contractId),
                ),
            },
            {
              label: "Reject",
              onClick: () =>
                void act("rejectTransferOffer", () =>
                  wallet!.rejectTransferOffer(offer.contractId),
                ),
            },
          ],
        }))}
        disabled={!ready}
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
