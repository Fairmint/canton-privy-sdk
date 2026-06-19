import { ed25519 } from "@noble/curves/ed25519.js";
import {
  base64ToBytes,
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
} from "canton-privy-sdk";

import "./styles.css";

type DemoStep = "connect" | "prepare" | "approve" | "submit";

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
  step: "connect",
  submitted: null,
  wallet: null,
};

const stepOrder: readonly DemoStep[] = [
  "connect",
  "prepare",
  "approve",
  "submit",
];
const stepLabels: Record<DemoStep, string> = {
  approve: "Approve signature",
  connect: "Connect wallet",
  prepare: "Prepare Canton work",
  submit: "Submit and verify",
};

render();

function render(): void {
  appRoot.innerHTML = `
    <main class="shell">
      <header class="topbar">
        <div>
          <h1>canton-privy-sdk demo</h1>
          <p>Browser-approved Canton signing with a Privy-style Solana wallet boundary.</p>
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
  if (state.step === "prepare") return renderPreparePanel();
  if (state.step === "approve") return renderApprovePanel();
  return renderSubmitPanel();
}

function renderConnectPanel(): string {
  const wallet = state.wallet;
  return `
    <div class="panel-header">
      <span class="eyebrow">Step 1</span>
      <h2>Connect a demo Privy Solana wallet</h2>
    </div>
    <div class="action-row">
      <button class="button primary" id="connectWallet" type="button">${wallet ? "Rotate demo wallet" : "Connect demo wallet"}</button>
      <button class="button secondary" id="resetDemo" type="button">Reset</button>
    </div>
    <div class="grid two">
      ${renderValueCard("Solana address", wallet?.solanaAddress ?? "Not connected")}
      ${renderValueCard("Canton fingerprint", wallet?.publicKeyFingerprint ?? "Not connected")}
    </div>
    ${renderWideValue("Public key base64", wallet?.publicKeyBase64 ?? "Not connected")}
    <div class="note">
      The demo key is generated in browser memory. The simulated backend receives public key material, prepared hashes, and user-approved signatures only.
    </div>
  `;
}

function renderPreparePanel(): string {
  const disabled = state.wallet ? "" : "disabled";
  return `
    <div class="panel-header">
      <span class="eyebrow">Step 2</span>
      <h2>Prepare Canton work</h2>
    </div>
    <label class="field">
      <span>Party ID prefix</span>
      <input id="partyPrefix" value="${escapeAttribute(state.partyPrefix)}" ${disabled} />
    </label>
    <div class="action-row">
      <button class="button primary" id="prepareOperation" type="button" ${disabled}>Prepare external party allocation</button>
    </div>
    ${state.prepared ? renderPreparedDetails(state.prepared) : renderEmptyState("Connect a wallet, choose a prefix, then prepare a Canton operation.")}
  `;
}

function renderApprovePanel(): string {
  const canSign = state.prepared && state.wallet && !state.signing;
  return `
    <div class="panel-header">
      <span class="eyebrow">Step 3</span>
      <h2>Approve the prepared hash</h2>
    </div>
    ${state.prepared ? renderWideValue("Prepared hash hex", state.prepared.preparedHashHex) : renderEmptyState("Prepare a Canton operation first.")}
    <div class="action-row">
      <button class="button primary" id="signOperation" type="button" ${canSign ? "" : "disabled"}>${state.signing ? "Waiting for approval" : "Open Privy approval"}</button>
    </div>
    ${state.signatureBase64 ? renderWideValue("Signature base64", state.signatureBase64) : ""}
  `;
}

function renderSubmitPanel(): string {
  const canSubmit = state.wallet && state.prepared && state.signatureBase64;
  const alreadySubmitted = state.submitted !== null;
  return `
    <div class="panel-header">
      <span class="eyebrow">Step 4</span>
      <h2>Submit and verify</h2>
    </div>
    <p class="panel-copy">
      This demo does not contact a Canton node. Clicking submit simulates the backend receiving the prepared hash and signature, then verifies the Ed25519 signature against the connected public key.
    </p>
    <div class="action-row">
      <button class="button primary" id="submitOperation" type="button" ${canSubmit ? "" : "disabled"}>${alreadySubmitted ? "Run verification again" : "Submit signed operation"}</button>
    </div>
    ${state.submitted ? renderSubmittedDetails(state.submitted) : renderEmptyState("Approve the prepared hash before submitting.")}
  `;
}

function renderBoundaryPanel(): string {
  return `
    <div class="panel-header compact">
      <span class="eyebrow">Approval boundary</span>
      <h2>What crosses the boundary</h2>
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
      <li>Private key stays in the browser wallet.</li>
      <li>SDK signs exact prepared hash bytes after approval.</li>
      <li>Backend receives public key, prepared id, and signature.</li>
      <li>Final submit is a local simulation that verifies the signature.</li>
    </ul>
    <div class="data-list">
      ${renderDataRow("Wallet", state.wallet?.solanaAddress ?? "Not connected")}
      ${renderDataRow("Party", state.prepared?.partyId ?? "Not prepared")}
      ${renderDataRow("Signature", state.signatureBase64 ? "User approved" : "Missing")}
      ${renderDataRow("Submit", state.submitted?.verified ? "Verified" : "Pending")}
    </div>
  `;
}

function renderPreparedDetails(prepared: PreparedOperation): string {
  return `
    <div class="details">
      ${renderWideValue("Party ID", prepared.partyId)}
      ${renderWideValue("Prepared hash hex", prepared.preparedHashHex)}
      <p class="panel-copy">
        In a real integration this hash comes from the Canton backend preparation step. The demo computes a deterministic hash from the payload below so the browser approval flow can run without Canton credentials.
      </p>
      <label class="field">
        <span>Demo intent payload</span>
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
        <small>${submitted.verified ? "The simulated backend accepted the signed prepared hash." : "The simulated backend rejected the signature."}</small>
      </div>
      <span>${submitted.acceptedAt}</span>
    </div>
    ${renderWideValue("Update ID", submitted.updateId)}
    <p class="panel-copy">
      A real Canton submit would return a ledger update id. This demo update id is derived from the prepared hash to make the submit step visible without a network dependency.
    </p>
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
    .querySelector("#prepareOperation")
    ?.addEventListener("click", prepareOperation);
  document
    .querySelector("#signOperation")
    ?.addEventListener("click", signOperation);
  document
    .querySelector("#submitOperation")
    ?.addEventListener("click", submitOperation);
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
  state.step = "prepare";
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
  state.step = "connect";
  state.submitted = null;
  state.wallet = null;
  render();
}

function prepareOperation(): void {
  if (!state.wallet) return fail("Connect a demo wallet first.");

  const partyPrefix = sanitizePartyPrefix(state.partyPrefix);
  state.partyPrefix = partyPrefix;
  const partyId = `${partyPrefix}::${state.wallet.publicKeyFingerprint}`;
  const payload = {
    network: "demo-devnet",
    partyHint: partyPrefix,
    partyId,
    provider: "demo-validator",
    publicKeyBase64: state.wallet.publicKeyBase64,
    publicKeyFingerprint: state.wallet.publicKeyFingerprint,
  };
  const preparedHashHex = hashCantonAuthorizationPayload({
    payload,
    purpose: "canton-external-party-demo",
  });

  state.prepared = {
    partyId,
    payload,
    preparedAt: new Date().toISOString(),
    preparedHashHex,
  };
  state.signatureBase64 = null;
  state.submitted = null;
  state.step = "approve";
  state.error = null;
  render();
}

async function signOperation(): Promise<void> {
  if (!state.wallet || !state.prepared)
    return fail("Prepare a Canton operation first.");

  state.signing = true;
  state.error = null;
  render();

  try {
    state.signatureBase64 =
      (await state.wallet.candidate.signHashHex?.(
        state.prepared.preparedHashHex,
        {
          buttonText: "Approve signature",
          description: `Sign the prepared Canton hash for ${state.prepared.partyId}.`,
          title: "Approve Canton signature",
        },
      )) ?? null;
    state.step = "submit";
  } catch (error) {
    fail(error instanceof Error ? error.message : "Signature approval failed.");
  } finally {
    state.signing = false;
    render();
  }
}

function submitOperation(): void {
  if (!state.wallet || !state.prepared || !state.signatureBase64) {
    return fail("Approve the prepared hash before submitting.");
  }

  const signature = base64ToBytes(state.signatureBase64);
  const message = hexToBytes(state.prepared.preparedHashHex);
  const verified = ed25519.verify(signature, message, state.wallet.publicKey);
  state.submitted = {
    acceptedAt: new Date().toISOString(),
    checks: [
      { label: "Prepared hash", value: "Received" },
      { label: "Signature", value: state.signatureBase64 },
      { label: "Public key", value: state.wallet.publicKeyBase64 },
      { label: "Verification", value: verified ? "Passed" : "Failed" },
    ],
    updateId: `demo-update-${state.prepared.preparedHashHex.slice(0, 16)}`,
    verified,
  };
  state.error = verified
    ? null
    : "The signature did not verify against the connected public key.";
  render();
}

async function signMessage(input: {
  readonly message: Uint8Array;
  readonly options?: {
    readonly uiOptions?: CantonPrivySigningUiOptionsOverride;
  };
}): Promise<{ readonly signature: Uint8Array }> {
  if (!state.wallet) throw new Error("No demo wallet is connected.");

  const approved = await requestApproval({
    description:
      input.options?.uiOptions?.description ??
      "Approve the prepared Canton hash with the selected wallet.",
    messageHex: bytesToHex(input.message),
    title: input.options?.uiOptions?.title ?? "Approve Canton signature",
  });

  if (!approved) {
    throw new Error("The user cancelled the Privy signing prompt.");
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
  if (step === "prepare") return state.prepared !== null;
  if (step === "approve") return state.signatureBase64 !== null;
  return state.submitted?.verified === true;
}

function stepDescription(step: DemoStep): string {
  if (step === "connect") return "Create a browser-only signer.";
  if (step === "prepare") return "Build a prepared Canton hash.";
  if (step === "approve") return "Open the user approval prompt.";
  return "Verify the signed operation.";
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
