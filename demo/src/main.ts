import { ed25519 } from "@noble/curves/ed25519.js";
import {
  base64ToBytes,
  buildCantonPartyId,
  bytesToBase58,
  bytesToBase64,
  bytesToHex,
  createSolanaPrivyCantonWalletCandidate,
  deriveCantonEd25519PublicKeyFingerprint,
  hashCantonAuthorizationPayload,
  hexToBytes,
  type CantonPrivySigningUiOptionsOverride,
  type CantonPrivyWalletCandidate,
  type SolanaPrivyWallet,
} from "@fairmint/canton-privy-sdk";

import "./styles.css";

type DemoStep = "connect" | "approve";
type DemoSigningMode = "auto" | "prompt";

interface DemoWalletState {
  readonly candidate: CantonPrivyWalletCandidate;
  readonly publicKey: Uint8Array;
  readonly publicKeyBase64: string;
  readonly publicKeyFingerprint: string;
  readonly secretKey: Uint8Array;
  readonly solanaAddress: string;
}

interface PreparedOperation {
  readonly partyId: string;
  readonly payload: Record<string, unknown>;
  readonly preparedAt: string;
  readonly preparedHashHex: string;
}

interface SubmittedOperation {
  readonly acceptedAt: string;
  readonly checks: readonly {
    readonly label: string;
    readonly value: string;
  }[];
  readonly updateId: string;
  readonly verified: boolean;
}

interface PendingApproval {
  readonly description: string;
  readonly messageHex: string;
  readonly resolve: (approved: boolean) => void;
  readonly title: string;
}

interface DemoState {
  error: string | null;
  partyPrefix: string;
  pendingApproval: PendingApproval | null;
  prepared: PreparedOperation | null;
  signatureBase64: string | null;
  signing: boolean;
  signingMode: DemoSigningMode;
  step: DemoStep;
  submitted: SubmittedOperation | null;
  wallet: DemoWalletState | null;
}

const app = document.querySelector<HTMLDivElement>("#app");
if (!app) throw new Error("Missing app root.");
const appRoot = app;

const state: DemoState = {
  error: null,
  partyPrefix: "demo-party",
  pendingApproval: null,
  prepared: null,
  signatureBase64: null,
  signing: false,
  signingMode: "auto",
  step: "connect",
  submitted: null,
  wallet: null,
};

const demoConfig = {
  cantonNetwork: "demo-devnet",
  provider: "demo-validator",
} as const;

const stepOrder: readonly DemoStep[] = ["connect", "approve"];
const stepLabels: Record<DemoStep, string> = {
  approve: "Sign action",
  connect: "Connect wallet",
};

render();

function render(): void {
  appRoot.innerHTML = `
    <main class="shell">
      <header class="topbar">
        <div>
          <h1>@fairmint/canton-privy-sdk demo</h1>
          <p>Sign a prepared Canton hash with a Privy wallet.</p>
        </div>
        <a class="text-link" href="https://github.com/Fairmint/canton-privy-sdk/wiki" target="_blank" rel="noreferrer">Wiki</a>
      </header>

      <section class="workspace">
        <aside class="stepper" aria-label="Demo steps">
          ${stepOrder.map((step, index) => renderStep(step, index)).join("")}
        </aside>

        <section class="panel primary-panel">
          ${renderPrimaryPanel()}
        </section>

        <aside class="panel boundary-panel">
          ${renderBoundaryPanel()}
        </aside>
      </section>

      ${state.error ? `<div class="toast error" role="alert">${escapeHtml(state.error)}</div>` : ""}
      ${state.pendingApproval ? renderApprovalModal(state.pendingApproval) : ""}
    </main>
  `;

  bindEvents();
}

function renderStep(step: DemoStep, index: number): string {
  const completed = isStepComplete(step);
  const active = state.step === step;
  return `
    <button class="step ${active ? "active" : ""} ${completed ? "complete" : ""}" data-step="${step}" type="button" aria-current="${active ? "step" : "false"}">
      <span class="step-index">${completed ? "✓" : String(index + 1)}</span>
      <span>
        <strong>${stepLabels[step]}</strong>
        <small>${stepDescription(step)}</small>
      </span>
    </button>
  `;
}

function renderPrimaryPanel(): string {
  if (state.step === "connect") return renderConnectPanel();
  return renderApprovePanel();
}

function renderConnectPanel(): string {
  const wallet = state.wallet;
  return `
    <div class="panel-header">
      <span class="eyebrow">Step 1</span>
      <h2>Connect a demo wallet</h2>
    </div>
    <div class="action-row">
      <button class="button primary" id="connectWallet" type="button">${wallet ? "Rotate demo wallet" : "Connect demo wallet"}</button>
      <button class="button secondary" id="resetDemo" type="button">Reset</button>
    </div>
    <div class="grid two">
      ${renderValueCard("Wallet address", wallet?.solanaAddress ?? "Not connected")}
      ${renderValueCard("Canton fingerprint", wallet?.publicKeyFingerprint ?? "Not connected")}
    </div>
    ${renderWideValue("Public key base64", wallet?.publicKeyBase64 ?? "Not connected")}
    <div class="note">Demo keys stay in browser memory.</div>
  `;
}

function renderApprovePanel(): string {
  const disabled = state.wallet && !state.signing ? "" : "disabled";
  const actionLabel = state.signing
    ? state.signingMode === "auto"
      ? "Signing"
      : "Waiting for approval"
    : state.submitted
      ? "Run demo action again"
      : state.signingMode === "auto"
        ? "Auto-sign action"
        : "Open approval prompt";
  return `
    <div class="panel-header">
      <span class="eyebrow">Step 2</span>
      <h2>Sign one Canton action</h2>
    </div>
    ${renderSigningModeControl()}
    <label class="field">
      <span>Party ID prefix</span>
      <input id="partyPrefix" value="${escapeAttribute(state.partyPrefix)}" ${disabled} />
    </label>
    <div class="action-row">
      <button class="button primary" id="runOperation" type="button" ${disabled}>${actionLabel}</button>
    </div>
    ${state.prepared ? renderPreparedDetails(state.prepared) : renderEmptyState(state.wallet ? "Choose a prefix, then sign." : "Connect a wallet first.")}
    ${state.signatureBase64 ? renderWideValue("Signature base64", state.signatureBase64) : ""}
    ${state.submitted ? renderSubmittedDetails(state.submitted) : ""}
  `;
}

function renderSigningModeControl(): string {
  const modes: readonly {
    readonly label: string;
    readonly mode: DemoSigningMode;
    readonly summary: string;
  }[] = [
    { label: "Auto-sign", mode: "auto", summary: "No wallet popup" },
    { label: "Prompt", mode: "prompt", summary: "Show approval modal" },
  ];

  return `
    <div class="mode-control" role="group" aria-label="Signing mode">
      ${modes
        .map(
          ({ label, mode, summary }) => `
            <button class="mode-button ${state.signingMode === mode ? "active" : ""}" data-signing-mode="${mode}" type="button" ${state.signing ? "disabled" : ""}>
              <strong>${label}</strong>
              <span>${summary}</span>
            </button>
          `,
        )
        .join("")}
    </div>
  `;
}

function renderBoundaryPanel(): string {
  return `
    <div class="panel-header compact">
      <span class="eyebrow">Approval boundary</span>
      <h2>Boundary</h2>
    </div>
    <div class="boundary-map" aria-hidden="true">
      <div>Browser wallet</div>
      <svg viewBox="0 0 120 24" role="img">
        <path d="M4 12h102" />
        <path d="m96 4 12 8-12 8" />
      </svg>
      <div>Backend</div>
    </div>
    <ul class="check-list">
      <li>Private key stays in the wallet.</li>
      <li>Backend receives the prepared hash.</li>
      <li>Browser returns the signature.</li>
    </ul>
    <div class="data-list">
      ${renderDataRow("Wallet", state.wallet?.solanaAddress ?? "Not connected")}
      ${renderDataRow("Mode", state.signingMode === "auto" ? "Auto-sign" : "Prompt")}
      ${renderDataRow("Party", state.prepared?.partyId ?? "Not prepared")}
      ${renderDataRow("Signature", state.signatureBase64 ? "Received" : "Missing")}
      ${renderDataRow("Result", state.submitted?.verified ? "Verified" : "Pending")}
    </div>
  `;
}

function renderPreparedDetails(prepared: PreparedOperation): string {
  return `
    <div class="details">
      ${renderWideValue("Party ID", prepared.partyId)}
      ${renderWideValue("Prepared hash hex", prepared.preparedHashHex)}
      <label class="field">
        <span>Payload</span>
        <pre>${escapeHtml(JSON.stringify(prepared.payload, null, 2))}</pre>
      </label>
    </div>
  `;
}

function renderSubmittedDetails(submitted: SubmittedOperation): string {
  return `
    <div class="result ${submitted.verified ? "success" : "error"}">
      <div>
        <strong>${submitted.verified ? "Signature verified" : "Signature rejected"}</strong>
        <small>${submitted.verified ? "Ready to submit to Canton." : "Check the signer."}</small>
      </div>
      <span>${submitted.acceptedAt}</span>
    </div>
    ${renderWideValue("Update ID", submitted.updateId)}
    <div class="data-list">
      ${submitted.checks.map((item) => renderDataRow(item.label, item.value)).join("")}
    </div>
  `;
}

function renderApprovalModal(approval: PendingApproval): string {
  return `
    <div class="modal-backdrop" role="presentation">
      <section class="modal" role="dialog" aria-modal="true" aria-labelledby="approvalTitle">
        <div class="modal-header">
          <span class="wallet-dot"></span>
          <div>
            <h2 id="approvalTitle">${escapeHtml(approval.title)}</h2>
            <p>${escapeHtml(approval.description)}</p>
          </div>
        </div>
        ${renderWideValue("Hash bytes", approval.messageHex)}
        <div class="modal-actions">
          <button class="button secondary" id="rejectApproval" type="button">Cancel</button>
          <button class="button primary" id="approveSignature" type="button">Approve signature</button>
        </div>
      </section>
    </div>
  `;
}

function renderValueCard(label: string, value: string): string {
  return `
    <div class="value-card">
      <span>${escapeHtml(label)}</span>
      <code title="${escapeAttribute(value)}">${escapeHtml(value)}</code>
      ${value.includes("Not ") ? "" : `<button class="copy" data-copy="${escapeAttribute(value)}" type="button">Copy</button>`}
    </div>
  `;
}

function renderWideValue(label: string, value: string): string {
  return `
    <label class="field">
      <span>${escapeHtml(label)}</span>
      <div class="code-row">
        <code title="${escapeAttribute(value)}">${escapeHtml(value)}</code>
        ${value.includes("Not ") ? "" : `<button class="copy" data-copy="${escapeAttribute(value)}" type="button">Copy</button>`}
      </div>
    </label>
  `;
}

function renderDataRow(label: string, value: string): string {
  return `
    <div class="data-row">
      <span>${escapeHtml(label)}</span>
      <strong title="${escapeAttribute(value)}">${escapeHtml(value)}</strong>
    </div>
  `;
}

function renderEmptyState(message: string): string {
  return `<div class="empty-state">${escapeHtml(message)}</div>`;
}

function bindEvents(): void {
  document
    .querySelector("#connectWallet")
    ?.addEventListener("click", connectWallet);
  document.querySelector("#resetDemo")?.addEventListener("click", resetDemo);
  document
    .querySelector("#runOperation")
    ?.addEventListener("click", runDemoOperation);
  document
    .querySelectorAll<HTMLButtonElement>("[data-signing-mode]")
    .forEach((button) => {
      button.addEventListener("click", () => {
        state.signingMode = button.dataset.signingMode as DemoSigningMode;
        state.error = null;
        render();
      });
    });
  document
    .querySelector("#approveSignature")
    ?.addEventListener("click", () => resolveApproval(true));
  document
    .querySelector("#rejectApproval")
    ?.addEventListener("click", () => resolveApproval(false));

  document
    .querySelectorAll<HTMLButtonElement>("[data-step]")
    .forEach((button) => {
      button.addEventListener("click", () => {
        state.step = button.dataset.step as DemoStep;
        state.error = null;
        render();
      });
    });

  document.querySelector("#partyPrefix")?.addEventListener("input", (event) => {
    state.partyPrefix = (event.target as HTMLInputElement).value;
  });

  document
    .querySelectorAll<HTMLButtonElement>("[data-copy]")
    .forEach((button) => {
      button.addEventListener("click", async () => {
        await navigator.clipboard.writeText(button.dataset.copy ?? "");
        button.textContent = "Copied";
        window.setTimeout(() => {
          button.textContent = "Copy";
        }, 900);
      });
    });
}

function connectWallet(): void {
  const secretKey = ed25519.utils.randomSecretKey();
  const publicKey = ed25519.getPublicKey(secretKey);
  const solanaAddress = bytesToBase58(publicKey);
  const publicKeyBase64 = bytesToBase64(publicKey);
  const wallet: SolanaPrivyWallet = {
    address: solanaAddress,
    standardWallet: { name: "Demo Privy Solana wallet" },
  };

  const candidate = createSolanaPrivyCantonWalletCandidate(
    wallet,
    signMessage,
    {
      defaultUiOptions: {
        buttonText: "Approve signature",
        description:
          "Sign the prepared Canton hash with the selected browser wallet.",
        title: "Approve Canton signature",
      },
    },
  );

  state.wallet = {
    candidate,
    publicKey,
    publicKeyBase64,
    publicKeyFingerprint:
      deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
    secretKey,
    solanaAddress,
  };
  state.prepared = null;
  state.signatureBase64 = null;
  state.submitted = null;
  state.step = "approve";
  state.error = null;
  render();
}

function resetDemo(): void {
  state.error = null;
  state.partyPrefix = "demo-party";
  state.pendingApproval = null;
  state.prepared = null;
  state.signatureBase64 = null;
  state.signing = false;
  state.signingMode = "auto";
  state.step = "connect";
  state.submitted = null;
  state.wallet = null;
  render();
}

async function runDemoOperation(): Promise<void> {
  if (!state.wallet) return fail("Connect a demo wallet first.");

  const prepared = buildPreparedOperation(state.wallet);
  state.prepared = prepared;
  state.signatureBase64 = null;
  state.submitted = null;
  state.signing = true;
  state.error = null;
  render();

  try {
    const signatureBase64 = await state.wallet.candidate.signHashHex?.(
      prepared.preparedHashHex,
      {
        buttonText: "Approve",
        description: `Sign for ${prepared.partyId}.`,
        showWalletUIs: state.signingMode === "prompt",
        title:
          state.signingMode === "auto"
            ? "Auto-sign Canton action"
            : "Approve Canton action",
      },
    );
    if (!signatureBase64) {
      throw new Error("The connected wallet did not return a signature.");
    }

    state.signatureBase64 = signatureBase64;
    state.submitted = verifySubmittedOperation(
      state.wallet,
      prepared,
      signatureBase64,
    );
  } catch (error) {
    fail(error instanceof Error ? error.message : "Signature approval failed.");
  } finally {
    state.signing = false;
    render();
  }
}

function buildPreparedOperation(wallet: DemoWalletState): PreparedOperation {
  const partyPrefix = sanitizePartyPrefix(state.partyPrefix);
  state.partyPrefix = partyPrefix;
  const partyId = buildCantonPartyId(partyPrefix, wallet.publicKeyFingerprint);
  const payload = {
    network: demoConfig.cantonNetwork,
    partyHint: partyPrefix,
    partyId,
    provider: demoConfig.provider,
    publicKeyBase64: wallet.publicKeyBase64,
    publicKeyFingerprint: wallet.publicKeyFingerprint,
  };
  const preparedHashHex = hashCantonAuthorizationPayload({
    payload,
    purpose: "canton-external-party-demo",
  });

  return {
    partyId,
    payload,
    preparedAt: new Date().toISOString(),
    preparedHashHex,
  };
}

function verifySubmittedOperation(
  wallet: DemoWalletState,
  prepared: PreparedOperation,
  signatureBase64: string,
): SubmittedOperation {
  const signature = base64ToBytes(signatureBase64);
  const message = hexToBytes(prepared.preparedHashHex);
  const verified = ed25519.verify(signature, message, wallet.publicKey);
  const submitted = {
    acceptedAt: new Date().toISOString(),
    checks: [
      { label: "Prepared hash", value: "Received" },
      { label: "Signature", value: signatureBase64 },
      { label: "Public key", value: wallet.publicKeyBase64 },
      { label: "Verification", value: verified ? "Passed" : "Failed" },
    ],
    updateId: `demo-update-${prepared.preparedHashHex.slice(0, 16)}`,
    verified,
  };
  state.error = verified
    ? null
    : "The signature did not verify against the connected public key.";
  return submitted;
}

async function signMessage(input: {
  readonly message: Uint8Array;
  readonly options?: {
    readonly uiOptions?: CantonPrivySigningUiOptionsOverride;
  };
}): Promise<{ readonly signature: Uint8Array }> {
  if (!state.wallet) throw new Error("No demo wallet is connected.");

  const showWalletUIs = input.options?.uiOptions?.showWalletUIs ?? true;
  if (showWalletUIs) {
    const approved = await requestApproval({
      description:
        input.options?.uiOptions?.description ?? "Sign the prepared hash.",
      messageHex: bytesToHex(input.message),
      title: input.options?.uiOptions?.title ?? "Approve Canton action",
    });

    if (!approved) {
      throw new Error("The user cancelled the Privy signing prompt.");
    }
  }

  return {
    signature: ed25519.sign(input.message, state.wallet.secretKey),
  };
}

function requestApproval(
  input: Omit<PendingApproval, "resolve">,
): Promise<boolean> {
  return new Promise((resolve) => {
    state.pendingApproval = { ...input, resolve };
    render();
  });
}

function resolveApproval(approved: boolean): void {
  const pendingApproval = state.pendingApproval;
  if (!pendingApproval) return;

  state.pendingApproval = null;
  pendingApproval.resolve(approved);
}

function isStepComplete(step: DemoStep): boolean {
  if (step === "connect") return state.wallet !== null;
  return state.submitted?.verified === true;
}

function stepDescription(step: DemoStep): string {
  if (step === "connect") return "Create a browser-only signer.";
  return "Prepare, sign, and verify.";
}

function sanitizePartyPrefix(value: string): string {
  const normalized = value
    .trim()
    .replace(/[^A-Za-z0-9._-]/g, "-")
    .slice(0, 80);
  return normalized || "demo-party";
}

function fail(message: string): void {
  state.error = message;
  render();
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function escapeAttribute(value: string): string {
  return escapeHtml(value).replace(/'/g, "&#39;");
}
