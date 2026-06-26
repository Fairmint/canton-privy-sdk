import type { ReactElement } from "react";

import {
  getCantonPrivySigningStatus,
  type CantonPrivySigningMode,
} from "@fairmint/canton-privy-sdk";

import { buildMockSendTransferInstruction } from "./cantonMocks";
import {
  demoConfig,
  spliceDefaults,
  stepDescription,
  stepLabels,
  stepOrder,
} from "./config";
import type {
  CreatedParty,
  DemoStep,
  MockBalanceSnapshot,
  PreparedOperation,
  SubmittedOperation,
} from "./types";

function DemoShell({
  boundary,
  children,
  error,
  onStepChange,
  step,
}: {
  readonly boundary: ReactElement;
  readonly children: ReactElement;
  readonly error: string | null;
  readonly onStepChange: (step: DemoStep) => void;
  readonly step: DemoStep;
}): ReactElement {
  return (
    <main className="shell">
      <header className="topbar">
        <div>
          <h1>@fairmint/canton-privy-sdk demo</h1>
          <p>
            Create a Canton party, enable receive preapproval, then send a
            mocked Amulet transfer with Privy.
          </p>
        </div>
        <a
          className="text-link"
          href="https://github.com/Fairmint/canton-privy-sdk/wiki"
          rel="noreferrer"
          target="_blank"
        >
          Wiki
        </a>
      </header>

      <section className="workspace">
        <aside aria-label="Demo steps" className="stepper">
          {stepOrder.map((demoStep, index) => (
            <button
              aria-current={step === demoStep ? "step" : "false"}
              className={`step ${step === demoStep ? "active" : ""}`}
              data-step={demoStep}
              key={demoStep}
              onClick={() => onStepChange(demoStep)}
              type="button"
            >
              <span className="step-index">{String(index + 1)}</span>
              <span>
                <strong>{stepLabels[demoStep]}</strong>
                <small>{stepDescription(demoStep)}</small>
              </span>
            </button>
          ))}
        </aside>

        <section className="panel primary-panel">{children}</section>
        <aside className="panel boundary-panel">{boundary}</aside>
      </section>

      {error ? (
        <div className="toast error" role="alert">
          {error}
        </div>
      ) : null}
    </main>
  );
}

function ConnectPanel({
  authenticated,
  creatingWallet,
  onCreateWallet,
  onLogin,
  onLogout,
  publicKeyFingerprint,
  ready,
  userLabel,
  walletAddress,
  walletLabel,
  walletsReady,
}: {
  readonly authenticated: boolean;
  readonly creatingWallet: boolean;
  readonly onCreateWallet: () => void;
  readonly onLogin: () => void;
  readonly onLogout: () => void;
  readonly publicKeyFingerprint: string | null;
  readonly ready: boolean;
  readonly userLabel: string | null;
  readonly walletAddress: string | null;
  readonly walletLabel: string | null;
  readonly walletsReady: boolean;
}): ReactElement {
  return (
    <section>
      <div className="panel-header">
        <span className="eyebrow">Step 1</span>
        <h2>Connect through Privy</h2>
      </div>
      <div className="action-row">
        {!authenticated ? (
          <button
            className="button primary"
            disabled={!ready}
            onClick={onLogin}
            type="button"
          >
            Log in with Privy
          </button>
        ) : null}
        {authenticated && !walletAddress ? (
          <button
            className="button primary"
            disabled={!walletsReady || creatingWallet}
            onClick={onCreateWallet}
            type="button"
          >
            {creatingWallet ? "Creating wallet" : "Create Solana wallet"}
          </button>
        ) : null}
        {authenticated ? (
          <button className="button secondary" onClick={onLogout} type="button">
            Log out
          </button>
        ) : null}
      </div>

      <div className="grid two">
        {renderValueCard(
          "Privy session",
          authenticated ? "Signed in" : "Not signed in",
        )}
        {renderValueCard("Wallet", walletLabel ?? "Not connected")}
      </div>
      <div className="grid two">
        {renderValueCard("Privy user", userLabel ?? "Not signed in")}
        {renderValueCard(
          "Canton fingerprint",
          publicKeyFingerprint ?? "Not registered",
        )}
      </div>
      {renderWideValue("Solana address", walletAddress ?? "Not connected")}
    </section>
  );
}

function PartyPanel({
  authenticated,
  canRun,
  creatingWallet,
  createdParty,
  onPartyPrefixChange,
  onRun,
  onSigningModeChange,
  onStepChange,
  partyPrefix,
  prepared,
  request,
  signatureBase64,
  signing,
  signingMode,
  submitted,
  walletAddress,
  walletsReady,
}: {
  readonly authenticated: boolean;
  readonly canRun: boolean;
  readonly creatingWallet: boolean;
  readonly createdParty: CreatedParty | null;
  readonly onPartyPrefixChange: (value: string) => void;
  readonly onRun: () => void;
  readonly onSigningModeChange: (value: CantonPrivySigningMode) => void;
  readonly onStepChange: (step: DemoStep) => void;
  readonly partyPrefix: string;
  readonly prepared: PreparedOperation | null;
  readonly request: PreparedOperation | null;
  readonly signatureBase64: string | null;
  readonly signing: boolean;
  readonly signingMode: CantonPrivySigningMode;
  readonly submitted: SubmittedOperation | null;
  readonly walletAddress: string | null;
  readonly walletsReady: boolean;
}): ReactElement {
  const actionLabel = signing
    ? signingMode === "auto"
      ? "Signing with Privy"
      : "Waiting for Privy prompt"
    : !authenticated
      ? "Log in on Step 1"
      : !walletAddress
        ? creatingWallet
          ? "Creating Solana wallet"
          : "Create Solana wallet"
        : submitted
          ? signingMode === "auto"
            ? "Create another party"
            : "Open Privy prompt again"
          : signingMode === "auto"
            ? "Auto-sign party creation"
            : "Open Privy prompt";
  const emptyState = !authenticated
    ? "Log in with Privy in Step 1 before creating a Canton party."
    : !walletAddress
      ? walletsReady
        ? "Create a Privy Solana wallet from this step, then create the Canton party."
        : "Privy wallet state is still loading."
      : getCantonPrivySigningStatus(
          "the prepared Canton party creation hash",
          signingMode,
        );

  return (
    <section>
      <div className="panel-header">
        <span className="eyebrow">Step 2</span>
        <h2>Create the Canton party</h2>
      </div>
      <p className="panel-copy">
        The mocked backend prepares the party creation work with defaults that
        would normally come from Canton configuration.
      </p>
      <div className="grid two">
        {renderValueCard("Network", demoConfig.cantonNetwork)}
        {renderValueCard("Provider", demoConfig.provider)}
      </div>
      {renderWideValue("Synchronizer ID", demoConfig.synchronizerId)}
      <SigningModeControl
        disabled={signing || creatingWallet}
        onChange={onSigningModeChange}
        signingMode={signingMode}
      />
      <label className="field">
        <span>Party ID prefix</span>
        <input
          disabled={!authenticated || signing || creatingWallet}
          onChange={(event) => onPartyPrefixChange(event.target.value)}
          value={partyPrefix}
        />
      </label>
      {request ? <RequestDetails request={request} /> : null}
      <div className="action-row">
        <button
          className="button primary"
          disabled={!canRun}
          onClick={onRun}
          type="button"
        >
          {actionLabel}
        </button>
        {createdParty ? (
          <button
            className="button secondary"
            onClick={() => onStepChange("transfer")}
            type="button"
          >
            Continue to preapproval
          </button>
        ) : null}
      </div>
      {!request && !prepared ? (
        <div className="empty-state">{emptyState}</div>
      ) : null}
      {prepared && prepared !== request ? (
        <PreparedDetails prepared={prepared} />
      ) : null}
      {signatureBase64
        ? renderWideValue("Signature base64", signatureBase64)
        : null}
      {createdParty ? <CreatedPartyDetails party={createdParty} /> : null}
      {submitted ? <SubmittedDetails submitted={submitted} /> : null}
    </section>
  );
}

function TransferPanel({
  authenticated,
  canRun,
  createdParty,
  onRun,
  onSigningModeChange,
  onStepChange,
  prepared,
  request,
  signatureBase64,
  signing,
  signingMode,
  submitted,
  walletAddress,
  walletsReady,
}: {
  readonly authenticated: boolean;
  readonly canRun: boolean;
  readonly createdParty: CreatedParty | null;
  readonly onRun: () => void;
  readonly onSigningModeChange: (value: CantonPrivySigningMode) => void;
  readonly onStepChange: (step: DemoStep) => void;
  readonly prepared: PreparedOperation | null;
  readonly request: PreparedOperation | null;
  readonly signatureBase64: string | null;
  readonly signing: boolean;
  readonly signingMode: CantonPrivySigningMode;
  readonly submitted: SubmittedOperation | null;
  readonly walletAddress: string | null;
  readonly walletsReady: boolean;
}): ReactElement {
  const actionLabel = signing
    ? signingMode === "auto"
      ? "Signing with Privy"
      : "Waiting for Privy prompt"
    : !authenticated
      ? "Log in on Step 1"
      : !createdParty
        ? "Create party first"
        : !walletAddress
          ? "Create Solana wallet"
          : submitted
            ? signingMode === "auto"
              ? "Auto-sign preapproval again"
              : "Open Privy prompt again"
            : signingMode === "auto"
              ? "Auto-sign preapproval"
              : "Open Privy prompt";
  const emptyState = !authenticated
    ? "Log in with Privy in Step 1 before approving a transfer."
    : !createdParty
      ? "Create the Canton party in Step 2 before approving transfer work."
      : !walletAddress
        ? walletsReady
          ? "Create a Privy Solana wallet before approving the transfer."
          : "Privy wallet state is still loading."
        : getCantonPrivySigningStatus(
            "the receive preapproval hash",
            signingMode,
          );

  return (
    <section>
      <div className="panel-header">
        <span className="eyebrow">Step 3</span>
        <h2>Enable receive preapproval</h2>
      </div>
      <p className="panel-copy">
        This mirrors apiv2's external-party setup proposal flow: prepare the
        proposal acceptance, sign it with Privy, then create the
        TransferPreapproval contract.
      </p>
      <SigningModeControl
        disabled={signing}
        onChange={onSigningModeChange}
        signingMode={signingMode}
      />
      <div className="grid two">
        {renderValueCard("Validator route", "setup-proposal/prepare-accept")}
        {renderValueCard("Splice choice", "ExternalPartySetupProposal_Accept")}
      </div>
      <div className="grid two">
        {renderValueCard("Receiver", createdParty?.partyId ?? "Missing")}
        {renderValueCard("Provider", demoConfig.providerPartyId)}
      </div>
      {renderWideValue(
        "Setup proposal contract",
        spliceDefaults.externalPartySetupProposalContractId,
      )}
      {request ? <RequestDetails request={request} /> : null}
      <div className="action-row">
        <button
          className="button primary"
          disabled={!canRun}
          onClick={onRun}
          type="button"
        >
          {actionLabel}
        </button>
        {submitted ? (
          <button
            className="button secondary"
            onClick={() => onStepChange("send")}
            type="button"
          >
            Continue to send
          </button>
        ) : null}
      </div>
      {!request && !prepared ? (
        <div className="empty-state">{emptyState}</div>
      ) : null}
      {prepared && prepared !== request ? (
        <PreparedDetails prepared={prepared} />
      ) : null}
      {signatureBase64
        ? renderWideValue("Signature base64", signatureBase64)
        : null}
      {submitted ? <SubmittedDetails submitted={submitted} /> : null}
    </section>
  );
}

function SendTransferPanel({
  authenticated,
  balance,
  canRefreshBalance,
  canRun,
  checkingBalance,
  createdParty,
  onRefreshBalance,
  onRun,
  onSigningModeChange,
  prepared,
  request,
  signatureBase64,
  signing,
  signingMode,
  submitted,
  walletAddress,
  walletsReady,
}: {
  readonly authenticated: boolean;
  readonly balance: MockBalanceSnapshot | null;
  readonly canRefreshBalance: boolean;
  readonly canRun: boolean;
  readonly checkingBalance: boolean;
  readonly createdParty: CreatedParty | null;
  readonly onRefreshBalance: () => void;
  readonly onRun: () => void;
  readonly onSigningModeChange: (value: CantonPrivySigningMode) => void;
  readonly prepared: PreparedOperation | null;
  readonly request: PreparedOperation | null;
  readonly signatureBase64: string | null;
  readonly signing: boolean;
  readonly signingMode: CantonPrivySigningMode;
  readonly submitted: SubmittedOperation | null;
  readonly walletAddress: string | null;
  readonly walletsReady: boolean;
}): ReactElement {
  const transfer = buildMockSendTransferInstruction(createdParty);
  const actionLabel = signing
    ? signingMode === "auto"
      ? "Signing with Privy"
      : "Waiting for Privy prompt"
    : !authenticated
      ? "Log in on Step 1"
      : !createdParty
        ? "Create party first"
        : !walletAddress
          ? "Create Solana wallet"
          : !balance
            ? "Get balance first"
            : submitted
              ? signingMode === "auto"
                ? "Auto-sign another send"
                : "Open Privy prompt again"
              : signingMode === "auto"
                ? "Auto-sign send"
                : "Open Privy prompt";
  const emptyState = !authenticated
    ? "Log in with Privy in Step 1 before sending a transfer."
    : !createdParty
      ? "Create the Canton party in Step 2 before sending a transfer."
      : !walletAddress
        ? walletsReady
          ? "Create a Privy Solana wallet before sending a transfer."
          : "Privy wallet state is still loading."
        : !balance
          ? "Read the mocked Amulet balance before preparing the transfer."
          : getCantonPrivySigningStatus(
              "the outbound CC transfer hash",
              signingMode,
            );

  return (
    <section>
      <div className="panel-header">
        <span className="eyebrow">Step 4</span>
        <h2>Send a CC transfer</h2>
      </div>
      <p className="panel-copy">
        This mirrors the Splice external-party transfer flow: read balance,
        prepare TransferPreapproval_Send, sign the prepared hash, then submit.
      </p>
      <SigningModeControl
        disabled={signing}
        onChange={onSigningModeChange}
        signingMode={signingMode}
      />
      <div className="grid two">
        {renderValueCard("Prepare call", "prepareExternalPartyCcTransfer")}
        {renderValueCard("Submit call", "submitExternalPartyCcTransfer")}
      </div>
      <div className="grid two">
        {renderValueCard("Amount", transfer.amount)}
        {renderValueCard("Receiver party", transfer.receiverPartyId)}
      </div>
      <div className="grid two">
        {renderValueCard("Sender party", createdParty?.partyId ?? "Missing")}
        {renderValueCard("Validator method", "prepareTransferPreapprovalSend")}
      </div>
      {renderWideValue(
        "Receiver preapproval",
        transfer.transferPreapprovalContractId,
      )}
      {renderWideValue("Transfer command", transfer.contractId)}
      {request ? <RequestDetails request={request} /> : null}
      <div className="action-row">
        <button
          className="button secondary"
          disabled={!canRefreshBalance || checkingBalance || signing}
          onClick={onRefreshBalance}
          type="button"
        >
          {checkingBalance ? "Reading balance" : "Get balance"}
        </button>
        <button
          className="button primary"
          disabled={!canRun}
          onClick={onRun}
          type="button"
        >
          {actionLabel}
        </button>
      </div>
      {balance ? <BalanceDetails balance={balance} /> : null}
      {!request && !prepared ? (
        <div className="empty-state">{emptyState}</div>
      ) : null}
      {prepared && prepared !== request ? (
        <PreparedDetails prepared={prepared} />
      ) : null}
      {signatureBase64
        ? renderWideValue("Signature base64", signatureBase64)
        : null}
      {submitted ? <SubmittedDetails submitted={submitted} /> : null}
    </section>
  );
}

function SigningModeControl({
  disabled,
  onChange,
  signingMode,
}: {
  readonly disabled: boolean;
  readonly onChange: (value: CantonPrivySigningMode) => void;
  readonly signingMode: CantonPrivySigningMode;
}): ReactElement {
  const modes: readonly {
    readonly description: string;
    readonly label: string;
    readonly mode: CantonPrivySigningMode;
  }[] = [
    {
      description: "Open Privy's confirmation UI",
      label: "Standard Privy prompt",
      mode: "prompt",
    },
    {
      description: "Sign with no wallet popup",
      label: "Auto-sign",
      mode: "auto",
    },
  ];

  return (
    <div className="mode-control" role="group" aria-label="Signing mode">
      {modes.map((option) => (
        <button
          aria-pressed={signingMode === option.mode}
          className={`mode-button ${
            signingMode === option.mode ? "active" : ""
          }`}
          disabled={disabled}
          key={option.mode}
          onClick={() => onChange(option.mode)}
          type="button"
        >
          <strong>{option.label}</strong>
          <span>{option.description}</span>
        </button>
      ))}
    </div>
  );
}

function BoundaryPanel({
  appId,
  balanceState,
  mode,
  partyState,
  sendState,
  transferState,
  walletAddress,
}: {
  readonly appId: string;
  readonly balanceState: string;
  readonly mode: string;
  readonly partyState: string;
  readonly sendState: string;
  readonly transferState: string;
  readonly walletAddress: string | null;
}): ReactElement {
  return (
    <>
      <div className="panel-header compact">
        <span className="eyebrow">Approval boundary</span>
        <h2>What crosses the boundary</h2>
      </div>
      <div aria-hidden="true" className="boundary-map">
        <div>Privy wallet</div>
        <svg role="img" viewBox="0 0 120 24">
          <path d="M4 12h102" />
          <path d="m96 4 12 8-12 8" />
        </svg>
        <div>Canton backend</div>
      </div>
      <ul className="check-list">
        <li>Privy owns login and wallet confirmation UI.</li>
        <li>
          The browser signs prepared party, preapproval, and transfer hashes.
        </li>
        <li>
          The backend receives public keys, balance reads, and signatures.
        </li>
      </ul>
      <div className="config-block">
        <h3>Demo state</h3>
        <div className="data-list">
          {renderDataRow("Mode", mode)}
          {renderDataRow("Privy app", appId)}
          {renderDataRow("Wallet", walletAddress ?? "Not connected")}
          {renderDataRow("Party", partyState)}
          {renderDataRow("Preapproval", transferState)}
          {renderDataRow("Balance", balanceState)}
          {renderDataRow("Send", sendState)}
          {renderDataRow("Network", demoConfig.cantonNetwork)}
          {renderDataRow("Provider", demoConfig.provider)}
          {renderDataRow("Synchronizer", demoConfig.synchronizerId)}
        </div>
      </div>
    </>
  );
}

function RequestDetails({
  request,
}: {
  readonly request: PreparedOperation;
}): ReactElement {
  return (
    <details className="request-details">
      <summary>
        <span>
          <strong>Request details</strong>
          <small>{request.operationTitle}</small>
        </span>
        <code>{`${request.preparedHashHex.slice(0, 20)}...`}</code>
      </summary>
      <div className="request-details-body">
        <div className="data-list">
          {renderDataRow("Target party", request.partyId)}
          {renderDataRow("Prepared", request.preparedAt)}
        </div>
        {renderWideValue("Prepared hash hex", request.preparedHashHex)}
        <pre>{JSON.stringify(request.payload, null, 2)}</pre>
      </div>
    </details>
  );
}

function PreparedDetails({
  prepared,
}: {
  readonly prepared: PreparedOperation;
}): ReactElement {
  return (
    <div className="config-block">
      <h3>{prepared.operationTitle}</h3>
      <div className="data-list">
        {renderDataRow("Target party", prepared.partyId)}
        {renderDataRow("Prepared", prepared.preparedAt)}
      </div>
      {renderWideValue("Prepared hash hex", prepared.preparedHashHex)}
      <pre>{JSON.stringify(prepared.payload, null, 2)}</pre>
    </div>
  );
}

function CreatedPartyDetails({
  party,
}: {
  readonly party: CreatedParty;
}): ReactElement {
  return (
    <div className="config-block">
      <h3>Mock party record</h3>
      <div className="data-list">
        {renderDataRow("Party", party.partyId)}
        {renderDataRow("Synchronizer", party.synchronizerId)}
        {renderDataRow("Provider", party.providerPartyId)}
        {renderDataRow("Fingerprint", party.publicKeyFingerprint)}
        {renderDataRow("Created", party.createdAt)}
        {renderDataRow("Update", party.updateId)}
      </div>
    </div>
  );
}

function BalanceDetails({
  balance,
}: {
  readonly balance: MockBalanceSnapshot;
}): ReactElement {
  return (
    <div className="config-block">
      <h3>Mock getBalance response</h3>
      <div className="data-list">
        {renderDataRow("SDK call", "getExternalPartyBalance")}
        {renderDataRow("Party", balance.partyId)}
        {renderDataRow("Unlocked", balance.unlockedBalance)}
        {renderDataRow("Locked", balance.lockedBalance)}
        {renderDataRow("Total", balance.totalBalance)}
        {renderDataRow("Fetched", balance.fetchedAt)}
      </div>
    </div>
  );
}

function SubmittedDetails({
  submitted,
}: {
  readonly submitted: SubmittedOperation;
}): ReactElement {
  return (
    <>
      <div className={`result ${submitted.verified ? "success" : "error"}`}>
        <div>
          <strong>
            {submitted.verified ? "Signature verified" : "Signature failed"}
          </strong>
          <small>
            {submitted.verified
              ? "The demo backend accepted the user-approved signature."
              : "The signature did not verify against the connected public key."}
          </small>
        </div>
        <code>{submitted.updateId}</code>
      </div>
      <div className="data-list">
        {submitted.checks.map((check) =>
          renderDataRow(check.label, check.value),
        )}
      </div>
    </>
  );
}

function renderValueCard(label: string, value: string): ReactElement {
  return (
    <div className="value-card">
      <span>{label}</span>
      <code>{value}</code>
    </div>
  );
}

function renderWideValue(label: string, value: string): ReactElement {
  return (
    <div className="code-row">
      <div>
        <span>{label}</span>
        <code>{value}</code>
      </div>
    </div>
  );
}

function renderDataRow(label: string, value: string): ReactElement {
  return (
    <div className="data-row" key={`${label}-${value.slice(0, 16)}`}>
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

export {
  BoundaryPanel,
  ConnectPanel,
  DemoShell,
  PartyPanel,
  SendTransferPanel,
  TransferPanel,
};
