import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { normalizeEd25519PublicKeyForCanton } from "@fairmint/canton-privy-sdk";
import {
  createCantonPrivyCip103Provider,
  onboardCantonPrivyParty,
  type CantonPrivyUserSignedProvider,
} from "@fairmint/canton-privy-sdk/browser";
import { createWallet, type Wallet } from "@fairmint/canton-node-sdk/wallets";

import { createSimulatedRegistry } from "../server/simulatedRegistry.js";
import { SIMULATION_NETWORK_ID } from "../server/simulationService.js";
import { SIMULATION_AUDIENCE } from "./api";
import { AppConfirmDialog } from "./AppConfirmDialog";
import { sdkApprovalMode, type ApprovalMode } from "./approval";
import { ApprovalModeCard } from "./ApprovalModeCard";
import { createDemoBackend } from "./backend";
import { CodePanel } from "./CodePanel";
import { describeError } from "./errors";
import { ProviderPanel, type RunAction } from "./ProviderPanel";
import { TokenWalletPanel } from "./TokenWalletPanel";
import type {
  ActivityItem,
  ControlMode,
  ManagedOperationResult,
  OperationSummary,
  SimulationParty,
  SimulationState,
} from "./types";
import { useSimulatedPrivyWallet } from "./useSimulatedPrivyWallet";
import { useDialogFocus } from "./useDialogFocus";

type ReplayAction =
  | {
      readonly action: "create-party";
      readonly mode: ControlMode;
      readonly requestId: string;
      readonly partyHint: string;
    }
  | {
      readonly action: "record-note";
      readonly mode: "managed";
      readonly requestId: string;
      readonly partyId: string;
      readonly note: string;
    };

interface LatestResult {
  readonly mode: ControlMode;
  readonly operation: OperationSummary;
}

/** The provider and the token wallet over it, for one party, key and simulation generation (not per approval mode). */
interface Connection {
  readonly partyId: string;
  readonly provider: CantonPrivyUserSignedProvider;
  readonly tokenWallet: Wallet;
}

const emptyState: SimulationState = {
  simulationOnly: true,
  parties: [],
  notes: [],
  operationCount: 0,
  tokens: { holdings: 0, mintOffers: 0, transferOffers: 0 },
};

export function App() {
  const backend = useMemo(() => createDemoBackend(), []);
  const [mode, setMode] = useState<ControlMode>("browser");
  const [approvalMode, setApprovalMode] =
    useState<ApprovalMode>("privy-prompt");
  // Read when a provider is built, so a new provider starts in the selected mode; a live one switches with setApproval.
  const approvalModeRef = useRef(approvalMode);
  const [activity, setActivity] = useState<readonly ActivityItem[]>([]);

  const addActivity = useCallback(
    (title: string, detail: string, tone: ActivityItem["tone"] = "success") => {
      setActivity((items) =>
        [{ id: crypto.randomUUID(), title, detail, tone }, ...items].slice(
          0,
          10,
        ),
      );
    },
    [],
  );

  const wallet = useSimulatedPrivyWallet({
    onSilentSign: () =>
      addActivity(
        "Privy signed silently",
        "Privy signed silently — the only consent was your app's dialog.",
        "warning",
      ),
  });
  const [browserHint, setBrowserHint] = useState("browser-party");
  const [managedHint, setManagedHint] = useState("managed-party");
  const [note, setNote] = useState("This note was signed through the SDK.");
  const [state, setState] = useState<SimulationState>(emptyState);
  const [busy, setBusy] = useState(false);
  const [loadingState, setLoadingState] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [latest, setLatest] = useState<LatestResult | null>(null);
  const [lastAction, setLastAction] = useState<ReplayAction | null>(null);
  const [managedSigner, setManagedSigner] = useState<
    ManagedOperationResult["signer"] | null
  >(null);
  const [generation, setGeneration] = useState(backend.generation);
  const [connection, setConnection] = useState<Connection | null>(null);

  const refreshState = useCallback(async () => {
    setState(await backend.getSimulationState());
  }, [backend]);

  useEffect(() => {
    void refreshState()
      .catch((cause: unknown) => setError(describeError(cause)))
      .finally(() => setLoadingState(false));
  }, [refreshState]);

  // The browser party is the one whose key is the current wallet's (a rotated key has no party yet).
  const browserParty = useMemo(() => {
    if (!wallet.publicKeyBase64) return undefined;
    const key = normalizeEd25519PublicKeyForCanton(wallet.publicKeyBase64);
    return [...state.parties]
      .reverse()
      .find(
        (party) =>
          party.controlMode === "browser" && party.publicKeyBase64 === key,
      );
  }, [state.parties, wallet.publicKeyBase64]);
  const managedParty = useMemo(
    () =>
      [...state.parties]
        .reverse()
        .find((party) => party.controlMode === "managed"),
    [state.parties],
  );
  const activeParty = mode === "browser" ? browserParty : managedParty;
  const browserPartyId = browserParty?.partyId ?? null;

  // The CIP-0103 provider and node-sdk's token wallet, rebuilt for each party, key and reset (an approval mode change
  // only calls provider.setApproval). A rebuild or reset ends the old token wallet: `isActive` refuses its in-flight
  // writes.
  useEffect(() => {
    setConnection(null);
    const userWallet = wallet.wallet;
    if (!userWallet || !browserPartyId) return;
    let live = true;
    void createCantonPrivyCip103Provider({
      wallet: {
        ...userWallet,
        approval: sdkApprovalMode(approvalModeRef.current),
      },
      audience: SIMULATION_AUDIENCE,
      partyId: browserPartyId,
      networkId: SIMULATION_NETWORK_ID,
      backend: backend.client,
    }).then(
      (provider) => {
        if (!live) return;
        // A mode switched while the provider was being built never reached setApproval: apply the live one now.
        provider.setApproval(sdkApprovalMode(approvalModeRef.current));
        setConnection({
          partyId: browserPartyId,
          provider,
          tokenWallet: createWallet({
            provider,
            partyId: browserPartyId,
            network: "devnet", // selects DA's API; the simulated registry answers in its place
            registry: createSimulatedRegistry(),
            isActive: () => live && generation === backend.generation,
          }),
        });
      },
      (cause: unknown) => {
        if (live) setError(describeError(cause));
      },
    );
    return () => {
      live = false;
    };
  }, [backend, browserPartyId, generation, wallet.wallet]);

  /** Runs one page action: busy while it runs, its outcome in the activity list, the server state refreshed. */
  const run: RunAction = useCallback(
    async (label, action, detail) => {
      setBusy(true);
      setError(null);
      try {
        const value = await action();
        addActivity(label, detail ? detail(value) : "Done.");
        return value;
      } catch (cause) {
        const message = describeError(cause);
        setError(message);
        addActivity(label, message, "neutral");
        return undefined;
      } finally {
        // Still busy while the state refreshes, so a Reset or another action cannot start and then be overwritten
        // by this older snapshot.
        await refreshState().catch(() => undefined);
        setBusy(false);
      }
    },
    [addActivity, refreshState],
  );

  const runAction = useCallback(
    async (action: ReplayAction, replay: boolean) => {
      setBusy(true);
      setError(null);
      try {
        let result: LatestResult;
        if (action.mode === "browser") {
          const userWallet = wallet.wallet;
          if (!userWallet) {
            throw new Error("The in-memory browser wallet is still loading.");
          }
          // The one call outside CIP-0103: the backend prepares the topology, the user approves it (in the selected
          // approval mode), Privy signs its multi-hash.
          const party = await onboardCantonPrivyParty({
            wallet: { ...userWallet, approval: sdkApprovalMode(approvalMode) },
            audience: SIMULATION_AUDIENCE,
            backend: backend.client,
            requestId: action.requestId,
            partyHint: action.partyHint,
          });
          result = {
            mode: "browser",
            operation: {
              kind: "party",
              partyId: party.partyId,
              // A recovered party was found on the ledger: nothing was signed, so there is no receipt.
              reference: party.recovered
                ? party.partyId
                : party.receipt.operationId,
              outcome: party.outcome,
            },
          };
        } else {
          if (!backend.managed) {
            throw new Error(
              "Managed wallets are server-only: run the local server (npm --prefix demo run dev) to try them.",
            );
          }
          const managed =
            action.action === "create-party"
              ? await backend.managed.createManagedParty({
                  requestId: action.requestId,
                  partyHint: action.partyHint,
                })
              : await backend.managed.recordManagedNote({
                  requestId: action.requestId,
                  partyId: action.partyId,
                  note: action.note,
                });
          setManagedSigner(managed.signer);
          result = { mode: "managed", operation: managed.operation };
        }
        setLatest(result);
        setLastAction(action);
        await refreshState();
        addActivity(
          replay ? "Replay answered" : labelFor(action.action),
          replay
            ? `${short(result.operation.reference)} · ${result.operation.outcome}${result.operation.updateId ? ` (${result.operation.updateId})` : ""}`
            : `${modeLabel(action.mode)} · ${result.operation.outcome}`,
        );
      } catch (cause) {
        setError(describeError(cause));
      } finally {
        setBusy(false);
      }
    },
    [addActivity, approvalMode, backend, refreshState, wallet.wallet],
  );

  const handleCreateParty = () => {
    const partyHint = mode === "browser" ? browserHint : managedHint;
    void runAction(
      {
        action: "create-party",
        mode,
        requestId: crypto.randomUUID(),
        partyHint,
      },
      false,
    );
  };

  const handleRecordManagedNote = () => {
    if (!managedParty) return;
    void runAction(
      {
        action: "record-note",
        mode: "managed",
        requestId: crypto.randomUUID(),
        partyId: managedParty.partyId,
        note,
      },
      false,
    );
  };

  const handleReset = async () => {
    setBusy(true);
    setError(null);
    try {
      // Bumps the generation first: every open token wallet refuses its writes from here on.
      const next = await backend.resetSimulation();
      await wallet.rotate();
      setState(next);
      setLatest(null);
      setLastAction(null);
      setManagedSigner(null);
      setActivity([]);
      addActivity(
        "Simulation reset",
        "Local parties, contracts, signers, challenges and idempotency records were cleared.",
        "neutral",
      );
    } catch (cause) {
      setError(describeError(cause));
    } finally {
      // Sync even when the reset failed: the old token wallet stays retired, and a new one is built for the bumped
      // generation, so writes work again instead of being refused until a later reset succeeds.
      setGeneration(backend.generation);
      setBusy(false);
    }
  };

  const handleApprovalMode = (next: ApprovalMode) => {
    if (next === approvalMode) return;
    // The same provider, switched from its next signature on: no rebuild, and an approval already open keeps its mode.
    connection?.provider.setApproval(sdkApprovalMode(next));
    approvalModeRef.current = next;
    setApprovalMode(next);
    addActivity(
      "Approval mode changed",
      next === "privy-prompt"
        ? "Privy's modal approves every signature. provider.setApproval switched the same provider."
        : "Your app's dialog approves, then Privy signs silently. provider.setApproval switched the same provider.",
      "neutral",
    );
  };

  const partyHint = mode === "browser" ? browserHint : managedHint;
  const setPartyHint = mode === "browser" ? setBrowserHint : setManagedHint;
  const latestForMode = latest?.mode === mode ? latest : null;
  const replayAvailable =
    lastAction?.mode === mode && lastAction.action === "create-party";
  const browserSteps = [
    { label: "Sign in (simulated)", done: wallet.wallet !== null },
    { label: "Create party (onboardCantonPrivyParty)", done: !!browserParty },
    { label: "Connect the CIP-0103 provider", done: connection !== null },
    { label: "Use the wallet (createWallet)", done: connection !== null },
  ];

  return (
    <div className="app-shell">
      <div className="simulation-banner" role="status">
        <WarningIcon />
        <strong>
          {backend.simulated
            ? "Simulation only — not production"
            : "Local simulation only"}
        </strong>
        <span>
          {backend.simulated
            ? "This hosted demo runs entirely in your browser. No real Privy account, Canton node, registry or backend server is contacted. All keys and state are in memory and clear on reload."
            : "No Privy account, Canton node or registry is contacted. All state and keys are in memory."}
        </span>
      </div>

      <header className="topbar">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            CP
          </div>
          <div>
            <h1>Canton + Privy integration lab</h1>
            <p>
              A Privy wallet as a CIP-0103 provider, and a token wallet on top
              of it.
            </p>
          </div>
        </div>
        <button
          className="button button-ghost"
          disabled={busy}
          onClick={() => void handleReset()}
        >
          <ResetIcon /> Reset all
        </button>
      </header>

      <main className="layout">
        <section className="workbench">
          <div className="mode-tabs" aria-label="Wallet kind">
            <ModeTab
              active={mode === "browser"}
              description="user-signed: the user approves every signature"
              label="Browser approval"
              onClick={() => {
                setMode("browser");
                setError(null);
              }}
            />
            <ModeTab
              active={mode === "managed"}
              description="privy-managed: an explicit server policy signs"
              label="Managed backend"
              onClick={() => {
                setMode("managed");
                setError(null);
              }}
            />
          </div>

          {mode === "browser" ? (
            <div className="flow-strip four" aria-label="Browser approval flow">
              {browserSteps.map((step, index) => (
                <div
                  className={`flow-step ${step.done ? "done" : ""}`}
                  key={step.label}
                >
                  <span>{index + 1}</span>
                  <strong>{step.label}</strong>
                  {index < browserSteps.length - 1 ? <ArrowIcon /> : null}
                </div>
              ))}
              <div className="flow-mode">
                {approvalMode === "privy-prompt"
                  ? "Privy modal"
                  : "App dialog → Privy signs silently"}
              </div>
            </div>
          ) : (
            <div className="flow-strip" aria-label="Managed backend flow">
              {[
                "API prepares bytes",
                "Policy approves, Privy signs",
                "API verifies, then submits",
              ].map((step, index) => (
                <div className="flow-step" key={step}>
                  <span>{index + 1}</span>
                  <strong>{step}</strong>
                  {index < 2 ? <ArrowIcon /> : null}
                </div>
              ))}
            </div>
          )}

          {error ? (
            <div className="error-banner" role="alert">
              <ErrorIcon />
              <div>
                <strong>Operation stopped</strong>
                <span>{error}</span>
              </div>
              <button
                onClick={() => setError(null)}
                type="button"
                aria-label="Dismiss error"
              >
                ×
              </button>
            </div>
          ) : null}

          <div className="content-grid">
            <div className="main-column">
              {mode === "browser" ? (
                <ApprovalModeCard
                  disabled={busy}
                  mode={approvalMode}
                  onChange={handleApprovalMode}
                />
              ) : null}

              <section className="panel action-panel">
                <PanelHeading
                  number="01"
                  title="Create the party"
                  copy={
                    mode === "browser"
                      ? "onboardCantonPrivyParty (user-signed), the one call outside CIP-0103: the backend prepares the party topology, the user approves it in the selected mode, Privy signs its hash."
                      : backend.managed
                        ? "privy-managed: the server finds or creates an in-memory managed wallet, and its policy approves the prepared topology before Privy signs."
                        : "privy-managed wallets are server-only, so this static build cannot run them. Run the local server (npm --prefix demo run dev)."
                  }
                />

                <SignerCard
                  mode={mode}
                  address={
                    mode === "browser"
                      ? wallet.address
                      : (managedSigner?.address ?? null)
                  }
                  loading={mode === "browser" ? wallet.loading : false}
                  policyId={managedSigner?.policyId ?? null}
                />

                {activeParty ? (
                  <div className="selected-party">
                    <CheckIcon />
                    <div>
                      <span>Your party</span>
                      <code>{short(activeParty.partyId, 30)}</code>
                    </div>
                  </div>
                ) : null}

                <label className="field">
                  <span>Party hint</span>
                  <input
                    autoComplete="off"
                    disabled={busy}
                    maxLength={32}
                    onChange={(event) => setPartyHint(event.target.value)}
                    pattern="[a-z][a-z0-9-]{1,31}"
                    value={partyHint}
                  />
                  <small>2–32 lowercase letters, digits, or hyphens.</small>
                </label>

                <div className="button-row">
                  <button
                    className="button button-primary"
                    disabled={
                      busy ||
                      (mode === "browser" ? !wallet.wallet : !backend.managed)
                    }
                    onClick={handleCreateParty}
                  >
                    {busy && mode === "browser" && !wallet.pendingApproval
                      ? "Working…"
                      : "Prepare party"}
                  </button>
                  {replayAvailable ? (
                    <button
                      className="button button-secondary"
                      disabled={busy}
                      onClick={() =>
                        lastAction && void runAction(lastAction, true)
                      }
                    >
                      Replay last request
                    </button>
                  ) : null}
                </div>
              </section>

              {mode === "browser" ? (
                <>
                  <ProviderPanel
                    busy={busy}
                    connecting={browserPartyId !== null && connection === null}
                    partyId={connection?.partyId ?? null}
                    provider={connection?.provider ?? null}
                    run={run}
                  />
                  <TokenWalletPanel
                    backend={backend}
                    busy={busy}
                    connecting={browserPartyId !== null && connection === null}
                    partyId={connection?.partyId ?? null}
                    provider={connection?.provider ?? null}
                    run={run}
                    wallet={connection?.tokenWallet ?? null}
                  />
                  <CodePanel />
                </>
              ) : (
                <section
                  className={`panel action-panel ${managedParty ? "" : "panel-muted"}`}
                >
                  <PanelHeading
                    number="02"
                    title="Record a local note"
                    copy="The same CIP-0103 provider path on the server: the policy approves the prepared note, Privy raw-signs it, the backend executes it."
                  />
                  <p className="quiet-copy">
                    A managed wallet has no approval UI; the Privy policy plus
                    your authorizeCommand are the consent.
                  </p>
                  {managedParty ? null : (
                    <div className="empty-callout">
                      Create a party in this mode first.
                    </div>
                  )}
                  <label className="field">
                    <span>Note</span>
                    <textarea
                      disabled={busy || !managedParty}
                      maxLength={280}
                      onChange={(event) => setNote(event.target.value)}
                      rows={3}
                      value={note}
                    />
                    <small>{note.length}/280 characters</small>
                  </label>
                  <button
                    className="button button-primary"
                    disabled={busy || !managedParty || !note.trim()}
                    onClick={handleRecordManagedNote}
                  >
                    Prepare note
                  </button>
                </section>
              )}
            </div>

            <aside className="side-column">
              <OperationInspector result={latestForMode} busy={busy} />
              <ActivityPanel items={activity} />
            </aside>
          </div>
        </section>

        <ServerStatePanel
          loading={loadingState}
          simulated={backend.simulated}
          state={state}
        />
      </main>

      {wallet.pendingApproval ? (
        <ApprovalDialog
          approval={wallet.pendingApproval}
          onApprove={() => void wallet.approve()}
          onReject={wallet.reject}
        />
      ) : null}
      {wallet.pendingConfirm ? (
        // Keyed by the confirmation: a new request remounts the dialog (Confirm starts disarmed, focus moves to
        // Cancel), and both buttons answer only the request this dialog rendered.
        <AppConfirmDialog
          answerConfirm={wallet.answerConfirm}
          key={wallet.pendingConfirm.id}
          request={wallet.pendingConfirm}
        />
      ) : null}
    </div>
  );
}

function ModeTab({
  active,
  description,
  label,
  onClick,
}: {
  readonly active: boolean;
  readonly description: string;
  readonly label: string;
  readonly onClick: () => void;
}) {
  return (
    <button
      aria-pressed={active}
      className={`mode-tab ${active ? "active" : ""}`}
      onClick={onClick}
      type="button"
    >
      <span className="mode-radio" aria-hidden="true" />
      <span>
        <strong>{label}</strong>
        <small>{description}</small>
      </span>
    </button>
  );
}

function PanelHeading({
  copy,
  number,
  title,
}: {
  readonly copy: string;
  readonly number: string;
  readonly title: string;
}) {
  return (
    <div className="panel-heading">
      <span className="section-number">{number}</span>
      <div>
        <h2>{title}</h2>
        <p>{copy}</p>
      </div>
    </div>
  );
}

function SignerCard({
  address,
  loading,
  mode,
  policyId,
}: {
  readonly address: string | null;
  readonly loading: boolean;
  readonly mode: ControlMode;
  readonly policyId: string | null;
}) {
  return (
    <div className="signer-card">
      <div className={`signer-icon ${mode}`}>
        {mode === "browser" ? <PersonIcon /> : <ServerIcon />}
      </div>
      <div className="signer-copy">
        <span>{mode === "browser" ? "Browser signer" : "Backend signer"}</span>
        <strong>
          {loading
            ? "Generating in-memory key…"
            : address
              ? short(address, 22)
              : mode === "managed"
                ? "Provisioned on first request"
                : "Unavailable"}
        </strong>
      </div>
      <div className="signer-meta">
        <span className="status-dot" />
        {mode === "browser" ? "Ephemeral" : (policyId ?? "Policy required")}
      </div>
    </div>
  );
}

function OperationInspector({
  busy,
  result,
}: {
  readonly busy: boolean;
  readonly result: LatestResult | null;
}) {
  return (
    <section className="panel inspector">
      <div className="mini-heading">
        <div>
          <span>Request inspector</span>
          <h3>{result ? "Latest operation" : "Waiting for a request"}</h3>
        </div>
        {busy ? (
          <span className="pulse" aria-label="Operation in progress" />
        ) : null}
      </div>
      {result ? (
        <div className="inspector-list">
          <InspectorRow
            label="Kind"
            value={
              result.operation.kind === "party"
                ? "Party (topology)"
                : "Transaction (CIP-0103)"
            }
          />
          <InspectorRow
            label={result.operation.kind === "party" ? "Operation" : "Command"}
            value={short(result.operation.reference, 24)}
            mono
          />
          <InspectorRow
            label="Party"
            value={short(result.operation.partyId, 24)}
            mono
          />
          <InspectorRow label="Outcome" value={result.operation.outcome} />
          {result.operation.updateId ? (
            <InspectorRow
              label="Update"
              value={result.operation.updateId}
              mono
            />
          ) : null}
        </div>
      ) : (
        <div className="inspector-empty">
          <InspectIcon />
          <p>Run an operation to inspect its ID, party and outcome.</p>
        </div>
      )}
    </section>
  );
}

function InspectorRow({
  label,
  mono = false,
  value,
}: {
  readonly label: string;
  readonly mono?: boolean;
  readonly value: string;
}) {
  return (
    <div className="inspector-row">
      <span>{label}</span>
      <strong className={mono ? "mono" : ""}>{value}</strong>
    </div>
  );
}

function ActivityPanel({ items }: { readonly items: readonly ActivityItem[] }) {
  return (
    <section className="panel activity-panel">
      <div className="mini-heading">
        <div>
          <span>Local activity</span>
          <h3>What just happened</h3>
        </div>
      </div>
      {items.length ? (
        <ol className="activity-list">
          {items.map((item) => (
            <li key={item.id}>
              <span className={`activity-marker ${item.tone}`} />
              <div>
                <strong>{item.title}</strong>
                <p>{item.detail}</p>
              </div>
            </li>
          ))}
        </ol>
      ) : (
        <p className="quiet-copy">Completed operations will appear here.</p>
      )}
    </section>
  );
}

function ServerStatePanel({
  loading,
  simulated,
  state,
}: {
  readonly loading: boolean;
  readonly simulated: boolean;
  readonly state: SimulationState;
}) {
  return (
    <aside className="server-state">
      <div className="server-state-heading">
        <div>
          <span>{simulated ? "In-browser memory" : "Local server memory"}</span>
          <h2>Verified state</h2>
        </div>
        <span className="memory-count">{state.operationCount} ops</span>
      </div>
      <p>
        {simulated
          ? "This is only what the in-browser simulation accepted after Ed25519 verification."
          : "This is only what the localhost server accepted after Ed25519 verification."}
      </p>
      <StateSection
        title="Parties"
        count={state.parties.length}
        loading={loading}
      >
        {state.parties.map((party) => (
          <PartyRow key={party.partyId} party={party} />
        ))}
      </StateSection>
      <StateSection title="Notes" count={state.notes.length} loading={loading}>
        {state.notes.map((item) => (
          <div className="state-row note-row" key={item.noteId}>
            <span className={`mode-glyph ${item.controlMode}`}>
              {item.controlMode === "browser" ? <PersonIcon /> : <ServerIcon />}
            </span>
            <div>
              <strong>{item.text}</strong>
              <small>
                {formatTime(item.recordedAt)} · {modeLabel(item.controlMode)}
              </small>
            </div>
          </div>
        ))}
      </StateSection>
      <section className="state-section">
        <div className="state-section-title">
          <h3>Token contracts</h3>
          <span>
            {state.tokens.holdings +
              state.tokens.mintOffers +
              state.tokens.transferOffers}
          </span>
        </div>
        <div className="token-counts">
          <span>
            <strong>{state.tokens.holdings}</strong> holdings
          </span>
          <span>
            <strong>{state.tokens.mintOffers}</strong> mint offers
          </span>
          <span>
            <strong>{state.tokens.transferOffers}</strong> transfer offers
          </span>
        </div>
      </section>
      <div className="state-footnote">
        {simulated
          ? "Reloading the page or pressing Reset all permanently clears this panel."
          : "Restarting the process or pressing Reset all permanently clears this panel."}
      </div>
    </aside>
  );
}

function StateSection({
  children,
  count,
  loading,
  title,
}: {
  readonly children: React.ReactNode;
  readonly count: number;
  readonly loading: boolean;
  readonly title: string;
}) {
  return (
    <section className="state-section">
      <div className="state-section-title">
        <h3>{title}</h3>
        <span>{count}</span>
      </div>
      <div className="state-list">
        {loading ? (
          <p className="quiet-copy">Loading…</p>
        ) : count ? (
          children
        ) : (
          <p className="quiet-copy">None yet.</p>
        )}
      </div>
    </section>
  );
}

function PartyRow({ party }: { readonly party: SimulationParty }) {
  return (
    <div className="state-row">
      <span className={`mode-glyph ${party.controlMode}`}>
        {party.controlMode === "browser" ? <PersonIcon /> : <ServerIcon />}
      </span>
      <div>
        <strong>{party.partyHint}</strong>
        <code>{short(party.partyId, 24)}</code>
        <small>
          {formatTime(party.createdAt)} · {modeLabel(party.controlMode)}
        </small>
      </div>
    </div>
  );
}

function ApprovalDialog({
  approval,
  onApprove,
  onReject,
}: {
  readonly approval: {
    readonly prompt: {
      readonly title: string;
      readonly description: string;
      readonly buttonText: string;
    };
    readonly payloadPreview: string;
  };
  readonly onApprove: () => void;
  readonly onReject: () => void;
}) {
  const dialogRef = useDialogFocus<HTMLElement>(onReject);
  return (
    <div className="dialog-backdrop" role="presentation">
      <section
        aria-labelledby="approval-title"
        aria-modal="true"
        className="approval-dialog privy-modal"
        ref={dialogRef}
        role="dialog"
      >
        <span className="dialog-badge privy">Simulated Privy modal</span>
        <div className="dialog-icon">
          <KeyIcon />
        </div>
        <h2 id="approval-title">{approval.prompt.title}</h2>
        <p>{approval.prompt.description}</p>
        <div className="payload-box">
          <span>Payload preview</span>
          <code>{approval.payloadPreview}…</code>
        </div>
        <div className="dialog-note">
          <LockIcon />
          <span>
            Privy&apos;s own UI (simulated), requested by the app with{" "}
            <code>showWalletUIs: true</code>. The private key stays in this
            browser tab.
          </span>
        </div>
        <div className="dialog-actions">
          <button
            className="button button-secondary"
            onClick={onReject}
            type="button"
          >
            Reject
          </button>
          <button
            className="button button-primary"
            onClick={onApprove}
            type="button"
          >
            {approval.prompt.buttonText}
          </button>
        </div>
      </section>
    </div>
  );
}

function labelFor(action: ReplayAction["action"]): string {
  return action === "create-party"
    ? "Party signature verified"
    : "Note signature verified";
}

function modeLabel(mode: ControlMode): string {
  return mode === "browser" ? "Browser approval" : "Managed backend";
}

function short(value: string, length = 18): string {
  if (value.length <= length) return value;
  const side = Math.floor((length - 1) / 2);
  return `${value.slice(0, side)}…${value.slice(-side)}`;
}

function formatTime(value: string): string {
  return new Intl.DateTimeFormat(undefined, {
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
  }).format(new Date(value));
}

function WarningIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24">
      <path d="M12 3 2.8 20h18.4L12 3Z" />
      <path d="M12 9v5M12 17.3v.1" />
    </svg>
  );
}
function ResetIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24">
      <path d="M4 11a8 8 0 1 1 2.3 6.7M4 11V5m0 6h6" />
    </svg>
  );
}
function ArrowIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24">
      <path d="m9 5 7 7-7 7" />
    </svg>
  );
}
function PersonIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24">
      <circle cx="12" cy="8" r="3.5" />
      <path d="M5 20c.7-4 3-6 7-6s6.3 2 7 6" />
    </svg>
  );
}
function ServerIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24">
      <rect x="4" y="4" width="16" height="6" rx="1.5" />
      <rect x="4" y="14" width="16" height="6" rx="1.5" />
      <path d="M8 7h.01M8 17h.01M12 7h5M12 17h5" />
    </svg>
  );
}
function CheckIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24">
      <path d="m5 12 4 4L19 6" />
    </svg>
  );
}
function ErrorIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24">
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7v6M12 17h.01" />
    </svg>
  );
}
function InspectIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24">
      <path d="M4 5h16v14H4zM8 9h8M8 13h5" />
    </svg>
  );
}
function KeyIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24">
      <circle cx="8" cy="12" r="4" />
      <path d="M12 12h9M17 12v3M20 12v2" />
    </svg>
  );
}
function LockIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24">
      <rect x="5" y="10" width="14" height="10" rx="2" />
      <path d="M8 10V7a4 4 0 0 1 8 0v3" />
    </svg>
  );
}
