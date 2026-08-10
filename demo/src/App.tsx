import { useCallback, useEffect, useMemo, useState } from "react";

import {
  toSafeCantonPrivyError,
  type CantonEd25519SigningRequest,
  type CantonPrivyOperationReceipt,
  type CantonPrivyPreparedOperation,
} from "@fairmint/canton-privy-sdk";
import { createCantonPrivyBrowserClient } from "@fairmint/canton-privy-sdk/browser";

import { SIMULATION_AUDIENCE, assertReceiptMatchesPrepared } from "./api";
import { createDemoBackend } from "./backend";
import type {
  ActivityItem,
  ControlMode,
  ManagedOperationResult,
  SimulationParty,
  SimulationState,
} from "./types";
import { useSimulatedPrivyWallet } from "./useSimulatedPrivyWallet";

type ReplayAction =
  | {
      readonly action: "create-party";
      readonly mode: ControlMode;
      readonly requestId: string;
      readonly partyHint: string;
    }
  | {
      readonly action: "record-note";
      readonly mode: ControlMode;
      readonly requestId: string;
      readonly partyId: string;
      readonly note: string;
    };

interface LatestResult {
  readonly mode: ControlMode;
  readonly prepared: CantonPrivyPreparedOperation;
  readonly receipt: CantonPrivyOperationReceipt | null;
}

interface CompletedResult extends LatestResult {
  readonly receipt: CantonPrivyOperationReceipt;
}

const emptyState: SimulationState = {
  simulationOnly: true,
  parties: [],
  notes: [],
  operationCount: 0,
};

export function App() {
  const backend = useMemo(() => createDemoBackend(), []);
  const wallet = useSimulatedPrivyWallet();
  const [mode, setMode] = useState<ControlMode>("browser");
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
  const [activity, setActivity] = useState<readonly ActivityItem[]>([]);

  const transport = backend.transport;
  const browserClient = useMemo(
    () =>
      wallet.signer
        ? createCantonPrivyBrowserClient({
            audience: SIMULATION_AUDIENCE,
            signer: wallet.signer,
            transport,
          })
        : null,
    [transport, wallet.signer],
  );

  const refreshState = useCallback(async () => {
    setState(await backend.getSimulationState());
  }, [backend]);

  useEffect(() => {
    void refreshState()
      .catch((cause: unknown) => setError(readError(cause)))
      .finally(() => setLoadingState(false));
  }, [refreshState]);

  const activeParty = useMemo(
    () =>
      [...state.parties].reverse().find((party) => party.controlMode === mode),
    [mode, state.parties],
  );

  const addActivity = useCallback(
    (title: string, detail: string, tone: ActivityItem["tone"] = "success") => {
      setActivity((items) =>
        [{ id: crypto.randomUUID(), title, detail, tone }, ...items].slice(
          0,
          6,
        ),
      );
    },
    [],
  );

  const runAction = useCallback(
    async (action: ReplayAction, replay: boolean) => {
      setBusy(true);
      setError(null);
      try {
        let result: CompletedResult;
        if (action.mode === "browser") {
          if (!wallet.signer || !browserClient) {
            throw new Error("The in-memory browser signer is still loading.");
          }
          if (action.action === "create-party") {
            const prepared = await browserClient.prepareParty({
              requestId: action.requestId,
              partyHint: action.partyHint,
            });
            setLatest((current) => ({
              mode: "browser",
              prepared,
              receipt:
                current?.prepared.operationId === prepared.operationId
                  ? current.receipt
                  : null,
            }));
            const receipt = await browserClient.approveAndSubmit(prepared);
            result = { mode: "browser", prepared, receipt };
          } else {
            const prepared = await backend.prepareBrowserNote({
              requestId: action.requestId,
              partyId: action.partyId,
              note: action.note,
              publicKeyBase64: wallet.signer.publicKeyBase64,
            });
            setLatest((current) => ({
              mode: "browser",
              prepared,
              receipt:
                current?.prepared.operationId === prepared.operationId
                  ? current.receipt
                  : null,
            }));
            const signed = await wallet.signer.signCantonPayload(
              toSigningRequest(prepared),
            );
            const receipt = assertReceiptMatchesPrepared(
              prepared,
              await transport.submitOperation({
                operationId: prepared.operationId,
                requestId: prepared.requestId,
                bindingToken: prepared.bindingToken,
                publicKeyBase64: wallet.signer.publicKeyBase64,
                signatureBase64: signed.signatureBase64,
              }),
            );
            result = { mode: "browser", prepared, receipt };
          }
        } else {
          const managed =
            action.action === "create-party"
              ? await backend.createManagedParty({
                  requestId: action.requestId,
                  partyHint: action.partyHint,
                })
              : await backend.recordManagedNote({
                  requestId: action.requestId,
                  partyId: action.partyId,
                  note: action.note,
                });
          setManagedSigner(managed.signer);
          result = {
            mode: "managed",
            prepared: managed.prepared,
            receipt: managed.receipt,
          };
        }
        setLatest(result);
        setLastAction(action);
        await refreshState();
        addActivity(
          replay ? "Idempotent replay returned" : labelFor(action.action),
          replay
            ? `The server returned the same receipt for ${short(result.receipt.operationId)}.`
            : `${modeLabel(action.mode)} · ${result.receipt.outcome}`,
        );
      } catch (cause) {
        setError(readError(cause));
      } finally {
        setBusy(false);
      }
    },
    [
      addActivity,
      backend,
      browserClient,
      refreshState,
      transport,
      wallet.signer,
    ],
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

  const handleRecordNote = () => {
    if (!activeParty) return;
    void runAction(
      {
        action: "record-note",
        mode,
        requestId: crypto.randomUUID(),
        partyId: activeParty.partyId,
        note,
      },
      false,
    );
  };

  const handleReset = async () => {
    setBusy(true);
    setError(null);
    try {
      const next = await backend.resetSimulation();
      await wallet.rotate();
      setState(next);
      setLatest(null);
      setLastAction(null);
      setManagedSigner(null);
      setActivity([]);
      addActivity(
        "Simulation reset",
        "Local parties, notes, signers, and idempotency records were cleared.",
        "neutral",
      );
    } catch (cause) {
      setError(readError(cause));
    } finally {
      setBusy(false);
    }
  };

  const partyHint = mode === "browser" ? browserHint : managedHint;
  const setPartyHint = mode === "browser" ? setBrowserHint : setManagedHint;
  const latestForMode = latest?.mode === mode ? latest : null;
  const replayAvailable = lastAction?.mode === mode;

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
            ? "This hosted demo runs entirely in your browser. No real Privy account, Canton node, or backend server is contacted. All keys and state are in memory and clear on reload."
            : "No Privy account or Canton node is contacted. All state and keys are in memory."}
        </span>
      </div>

      <header className="topbar">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            CP
          </div>
          <div>
            <h1>Canton + Privy integration lab</h1>
            <p>See exactly where browser and backend responsibilities split.</p>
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
          <div className="mode-tabs" aria-label="Signing mode">
            <ModeTab
              active={mode === "browser"}
              description="A person approves every signature"
              label="Browser approval"
              onClick={() => {
                setMode("browser");
                setError(null);
              }}
            />
            <ModeTab
              active={mode === "managed"}
              description="An explicit server policy signs"
              label="Managed backend"
              onClick={() => {
                setMode("managed");
                setError(null);
              }}
            />
          </div>

          <div className="flow-strip" aria-label={`${modeLabel(mode)} flow`}>
            {(mode === "browser"
              ? [
                  "API prepares bytes",
                  "Browser asks approval",
                  "API verifies signature",
                ]
              : [
                  "API prepares bytes",
                  "Policy permits rawSign",
                  "API verifies signature",
                ]
            ).map((step, index) => (
              <div className="flow-step" key={step}>
                <span>{index + 1}</span>
                <strong>{step}</strong>
                {index < 2 ? <ArrowIcon /> : null}
              </div>
            ))}
          </div>

          <div className="content-grid">
            <div className="main-column">
              <section className="panel action-panel">
                <PanelHeading
                  number="01"
                  title="Create a simulated party"
                  copy={
                    mode === "browser"
                      ? "The backend prepares the bytes, then your in-memory browser wallet must explicitly approve them."
                      : "The backend provisions an in-memory managed wallet and checks an explicit allow policy before signing."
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
                    disabled={busy || (mode === "browser" && !wallet.signer)}
                    onClick={handleCreateParty}
                  >
                    {busy && !wallet.pendingApproval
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

              <section
                className={`panel action-panel ${activeParty ? "" : "panel-muted"}`}
              >
                <PanelHeading
                  number="02"
                  title="Record a local note"
                  copy="This exercises the same signer boundary with an interactive-submission payload. It does not create a Canton contract."
                />
                {activeParty ? (
                  <div className="selected-party">
                    <CheckIcon />
                    <div>
                      <span>Selected simulated party</span>
                      <code>{short(activeParty.partyId, 30)}</code>
                    </div>
                  </div>
                ) : (
                  <div className="empty-callout">
                    Create a party in this mode first.
                  </div>
                )}
                <label className="field">
                  <span>Note</span>
                  <textarea
                    disabled={busy || !activeParty}
                    maxLength={280}
                    onChange={(event) => setNote(event.target.value)}
                    rows={3}
                    value={note}
                  />
                  <small>{note.length}/280 characters</small>
                </label>
                <button
                  className="button button-primary"
                  disabled={busy || !activeParty || !note.trim()}
                  onClick={handleRecordNote}
                >
                  Prepare note
                </button>
              </section>
            </div>

            <aside className="side-column">
              <OperationInspector result={latestForMode} busy={busy} />
              <ActivityPanel items={activity} />
            </aside>
          </div>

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
          <InspectorRow label="Purpose" value={result.prepared.purpose} />
          <InspectorRow
            label="Operation"
            value={short(result.prepared.operationId, 24)}
            mono
          />
          <InspectorRow
            label="Party"
            value={short(result.prepared.partyId, 24)}
            mono
          />
          <InspectorRow
            label="Receipt"
            value={result.receipt?.outcome ?? "awaiting approval"}
          />
          <details>
            <summary>Prepared payload</summary>
            <code>{result.prepared.payloadHex.slice(0, 160)}…</code>
          </details>
        </div>
      ) : (
        <div className="inspector-empty">
          <InspectIcon />
          <p>
            Prepare an operation to inspect its bound ID, purpose, and payload
            bytes.
          </p>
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
  return (
    <div className="dialog-backdrop" role="presentation">
      <section
        aria-labelledby="approval-title"
        aria-modal="true"
        className="approval-dialog"
        role="dialog"
      >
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
          The private key stays in this browser tab.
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

function toSigningRequest(
  prepared: CantonPrivyPreparedOperation,
): CantonEd25519SigningRequest {
  return {
    operationId: prepared.operationId,
    purpose: prepared.purpose,
    partyId: prepared.partyId,
    publicKeyBase64: prepared.publicKeyBase64,
    publicKeyFingerprint: prepared.publicKeyFingerprint,
    synchronizerId: prepared.synchronizerId,
    payloadHex: prepared.payloadHex,
    payloadBase64: prepared.payloadBase64,
    issuedAt: prepared.issuedAt,
    expiresAt: prepared.expiresAt,
    ...(prepared.context ? { context: prepared.context } : {}),
  };
}

function readError(value: unknown): string {
  if (value instanceof Error) {
    const safe = toSafeCantonPrivyError(value);
    return safe.message === "The Privy-backed Canton operation failed."
      ? value.message
      : safe.message;
  }
  return "The operation failed.";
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
