import "./polyfills";

import { ed25519 } from "@noble/curves/ed25519.js";
import { PrivyProvider, useLogin, usePrivy } from "@privy-io/react-auth";
import {
  toSolanaWalletConnectors,
  useCreateWallet,
  useSignMessage,
  useWallets,
  type ConnectedStandardSolanaWallet,
} from "@privy-io/react-auth/solana";
import {
  StrictMode,
  useCallback,
  useMemo,
  useState,
  type ReactElement,
} from "react";
import { createRoot } from "react-dom/client";

import {
  base58ToBytes,
  bytesToBase58,
  bytesToBase64,
  createSolanaPrivyCantonWalletCandidateForMode,
  deriveCantonEd25519PublicKeyFingerprint,
  hexToBytes,
  type CantonPrivySigningMode,
  type CantonPrivySigningUiOptionsOverride,
  type CantonPrivyWalletCandidate,
  type SolanaPrivySignMessage,
} from "@fairmint/canton-privy-sdk";

import {
  BoundaryPanel,
  ConnectPanel,
  DemoShell,
  PartyPanel,
  SendTransferPanel,
  TransferPanel,
} from "./components";
import {
  buildPartyPreparedOperation,
  buildSendTransferPreparedOperation,
  buildTransferPreparedOperation,
  extractPartyPrefix,
  mockCreatedParty,
  mockGetCantonBalance,
  verifySubmittedOperation,
} from "./cantonMocks";
import {
  demoSigningUiOptions,
  formatSigningMode,
  normalizeSignatureResult,
} from "./signing";
import type {
  CreatedParty,
  DemoStep,
  LocalWalletState,
  MockBalanceSnapshot,
  PreparedOperation,
  SubmittedOperation,
} from "./types";
import { maskAppId, readErrorMessage } from "./utils";

import "./styles.css";

const app = document.querySelector<HTMLDivElement>("#app");
if (!app) throw new Error("Missing app root.");

const privyAppId = import.meta.env.VITE_PRIVY_APP_ID?.trim() || null;

createRoot(app).render(
  <StrictMode>
    {privyAppId ? (
      <PrivyProvider
        appId={privyAppId}
        config={{
          appearance: {
            accentColor: "#4f46e5",
            showWalletLoginFirst: false,
            theme: "light",
            walletChainType: "solana-only",
          },
          embeddedWallets: {
            showWalletUIs: true,
            solana: {
              createOnLogin: "all-users",
            },
          },
          externalWallets: {
            solana: {
              connectors: toSolanaWalletConnectors(),
            },
          },
          loginMethods: ["email", "wallet"],
        }}
      >
        <PrivyDemo appId={privyAppId} />
      </PrivyProvider>
    ) : (
      <UnconfiguredDemo />
    )}
  </StrictMode>,
);

function PrivyDemo({ appId }: { readonly appId: string }): ReactElement {
  const [createdParty, setCreatedParty] = useState<CreatedParty | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [partyPrefix, setPartyPrefix] = useState("demo-party");
  const [partyPrepared, setPartyPrepared] = useState<PreparedOperation | null>(
    null,
  );
  const [partySignatureBase64, setPartySignatureBase64] = useState<
    string | null
  >(null);
  const [partySubmitted, setPartySubmitted] =
    useState<SubmittedOperation | null>(null);
  const [signingStep, setSigningStep] = useState<Exclude<
    DemoStep,
    "connect"
  > | null>(null);
  const [signingMode, setSigningMode] =
    useState<CantonPrivySigningMode>("prompt");
  const [step, setStep] = useState<DemoStep>("connect");
  const [transferPrepared, setTransferPrepared] =
    useState<PreparedOperation | null>(null);
  const [transferSignatureBase64, setTransferSignatureBase64] = useState<
    string | null
  >(null);
  const [transferSubmitted, setTransferSubmitted] =
    useState<SubmittedOperation | null>(null);
  const [balance, setBalance] = useState<MockBalanceSnapshot | null>(null);
  const [checkingBalance, setCheckingBalance] = useState(false);
  const [sendPrepared, setSendPrepared] = useState<PreparedOperation | null>(
    null,
  );
  const [sendSignatureBase64, setSendSignatureBase64] = useState<string | null>(
    null,
  );
  const [sendSubmitted, setSendSubmitted] = useState<SubmittedOperation | null>(
    null,
  );
  const [creatingWallet, setCreatingWallet] = useState(false);

  const { authenticated, logout, ready, user } = usePrivy();
  const { login } = useLogin({
    onComplete: () => {
      setError(null);
      setStep("party");
    },
    onError: (loginError) => {
      setError(readErrorMessage(loginError, "Privy login failed."));
    },
  });
  const { ready: walletsReady, wallets } = useWallets();
  const { createWallet } = useCreateWallet();
  const { signMessage } = useSignMessage();

  const activeWallet = useMemo(
    () =>
      wallets.find((wallet) => wallet.standardWallet.name === "Privy") ??
      wallets[0] ??
      null,
    [wallets],
  );

  const signMessageAdapter = useCallback<
    SolanaPrivySignMessage<ConnectedStandardSolanaWallet>
  >(
    async ({ message, options, wallet }) => {
      const privySignMessage = signMessage as unknown as (input: {
        readonly message: Uint8Array;
        readonly options?: {
          readonly uiOptions?: CantonPrivySigningUiOptionsOverride;
        };
        readonly wallet: ConnectedStandardSolanaWallet;
      }) => Promise<unknown>;
      const result = await privySignMessage(
        options === undefined
          ? { message, wallet }
          : {
              message,
              options,
              wallet,
            },
      );

      return { signature: normalizeSignatureResult(result) };
    },
    [signMessage],
  );

  const candidate = useMemo(
    () =>
      activeWallet
        ? createSolanaPrivyCantonWalletCandidateForMode(
            activeWallet,
            signMessageAdapter,
            {
              defaultUiOptions: demoSigningUiOptions(
                signingMode,
                "the prepared Canton hash",
              ),
              label: activeWallet.standardWallet.name,
              signingMode,
            },
          )
        : null,
    [activeWallet, signMessageAdapter, signingMode],
  );

  const publicKeyFingerprint = candidate?.publicKeyBase64
    ? deriveCantonEd25519PublicKeyFingerprint(candidate.publicKeyBase64)
    : null;
  const partyRequest = useMemo(
    () =>
      candidate
        ? tryBuildPreparedOperation(() =>
            buildPartyPreparedOperation(partyPrefix, candidate),
          )
        : null,
    [candidate, partyPrefix],
  );
  const transferRequest = useMemo(
    () =>
      createdParty && candidate
        ? buildTransferPreparedOperation(createdParty, candidate)
        : null,
    [candidate, createdParty],
  );
  const sendRequest = useMemo(
    () =>
      createdParty && candidate && balance
        ? buildSendTransferPreparedOperation(createdParty, candidate, balance)
        : null,
    [balance, candidate, createdParty],
  );

  const handleCreateWallet = async (): Promise<boolean> => {
    setCreatingWallet(true);
    setError(null);
    try {
      await createWallet({ createAdditional: false });
      setStep("party");
      return true;
    } catch (walletError) {
      setError(
        readErrorMessage(walletError, "Could not create a Privy wallet."),
      );
      return false;
    } finally {
      setCreatingWallet(false);
    }
  };

  const handleLogout = async (): Promise<void> => {
    await logout();
    setCreatedParty(null);
    setPartyPrepared(null);
    setPartySignatureBase64(null);
    setPartySubmitted(null);
    setTransferPrepared(null);
    setTransferSignatureBase64(null);
    setTransferSubmitted(null);
    setBalance(null);
    setCheckingBalance(false);
    setSendPrepared(null);
    setSendSignatureBase64(null);
    setSendSubmitted(null);
    setStep("connect");
  };

  const requireSigningWallet = async (): Promise<{
    readonly activeWallet: ConnectedStandardSolanaWallet;
    readonly candidate: CantonPrivyWalletCandidate;
  } | null> => {
    if (!authenticated) {
      setError("Log in with Privy in Step 1 before signing Canton work.");
      setStep("connect");
      return null;
    }

    if (!candidate || !activeWallet) {
      if (!walletsReady) {
        setError("Privy wallet state is still loading. Try again in a moment.");
        return null;
      }
      await handleCreateWallet();
      return null;
    }

    return { activeWallet, candidate };
  };

  const createParty = async (): Promise<void> => {
    const signingWallet = await requireSigningWallet();
    if (!signingWallet) return;

    setPartySignatureBase64(null);
    setPartySubmitted(null);
    setCreatedParty(null);
    setTransferPrepared(null);
    setTransferSignatureBase64(null);
    setTransferSubmitted(null);
    setBalance(null);
    setSendPrepared(null);
    setSendSignatureBase64(null);
    setSendSubmitted(null);
    setSigningStep("party");
    setError(null);

    try {
      const nextPrepared =
        partyRequest ??
        buildPartyPreparedOperation(partyPrefix, signingWallet.candidate);
      setPartyPrefix(extractPartyPrefix(nextPrepared));
      setPartyPrepared(nextPrepared);

      const nextSignatureBase64 = await signingWallet.candidate.signHashHex?.(
        nextPrepared.preparedHashHex,
        demoSigningUiOptions(
          signingMode,
          `the Canton party creation for ${nextPrepared.partyId}`,
        ),
      );
      if (!nextSignatureBase64) {
        throw new Error("Privy did not return a signature.");
      }

      const nextSubmitted = verifySubmittedOperation({
        prepared: nextPrepared,
        publicKey: base58ToBytes(signingWallet.activeWallet.address),
        publicKeyBase64: signingWallet.candidate.publicKeyBase64 ?? "",
        signatureBase64: nextSignatureBase64,
      });

      setPartySignatureBase64(nextSignatureBase64);
      setPartySubmitted(nextSubmitted);
      setCreatedParty(
        mockCreatedParty({
          candidate: signingWallet.candidate,
          prepared: nextPrepared,
          submitted: nextSubmitted,
        }),
      );
    } catch (signError) {
      setError(readErrorMessage(signError, "Party creation failed."));
    } finally {
      setSigningStep(null);
    }
  };

  const approveTransfer = async (): Promise<void> => {
    if (!createdParty) {
      setError("Create a Canton party in Step 2 before approving transfers.");
      setStep("party");
      return;
    }

    const signingWallet = await requireSigningWallet();
    if (!signingWallet) return;

    setTransferSignatureBase64(null);
    setTransferSubmitted(null);
    setSigningStep("transfer");
    setError(null);

    try {
      const nextPrepared =
        transferRequest ??
        buildTransferPreparedOperation(createdParty, signingWallet.candidate);
      setTransferPrepared(nextPrepared);

      const nextSignatureBase64 = await signingWallet.candidate.signHashHex?.(
        nextPrepared.preparedHashHex,
        demoSigningUiOptions(
          signingMode,
          `the Splice transfer preapproval for ${createdParty.partyId}`,
        ),
      );
      if (!nextSignatureBase64) {
        throw new Error("Privy did not return a signature.");
      }

      setTransferSignatureBase64(nextSignatureBase64);
      setTransferSubmitted(
        verifySubmittedOperation({
          prepared: nextPrepared,
          publicKey: base58ToBytes(signingWallet.activeWallet.address),
          publicKeyBase64: signingWallet.candidate.publicKeyBase64 ?? "",
          signatureBase64: nextSignatureBase64,
        }),
      );
    } catch (signError) {
      setError(readErrorMessage(signError, "Transfer preapproval failed."));
    } finally {
      setSigningStep(null);
    }
  };

  const refreshBalance = async (): Promise<void> => {
    if (!createdParty) {
      setError("Create a Canton party in Step 2 before reading balance.");
      setStep("party");
      return;
    }

    const signingWallet = await requireSigningWallet();
    if (!signingWallet) return;

    setCheckingBalance(true);
    setError(null);

    try {
      setBalance(
        mockGetCantonBalance({
          candidate: signingWallet.candidate,
          party: createdParty,
          submittedSend: sendSubmitted,
        }),
      );
      setStep("send");
    } finally {
      setCheckingBalance(false);
    }
  };

  const sendTransfer = async (): Promise<void> => {
    if (!createdParty) {
      setError("Create a Canton party in Step 2 before sending transfers.");
      setStep("party");
      return;
    }

    const signingWallet = await requireSigningWallet();
    if (!signingWallet) return;

    const balanceBefore =
      balance ??
      mockGetCantonBalance({
        candidate: signingWallet.candidate,
        party: createdParty,
        submittedSend: sendSubmitted,
      });

    setBalance(balanceBefore);
    setSendSignatureBase64(null);
    setSendSubmitted(null);
    setSigningStep("send");
    setError(null);

    try {
      const nextPrepared =
        sendRequest ??
        buildSendTransferPreparedOperation(
          createdParty,
          signingWallet.candidate,
          balanceBefore,
        );
      setSendPrepared(nextPrepared);

      const nextSignatureBase64 = await signingWallet.candidate.signHashHex?.(
        nextPrepared.preparedHashHex,
        demoSigningUiOptions(
          signingMode,
          `the outbound Canton Coin transfer from ${createdParty.partyId}`,
        ),
      );
      if (!nextSignatureBase64) {
        throw new Error("Privy did not return a signature.");
      }

      const nextSubmitted = verifySubmittedOperation({
        prepared: nextPrepared,
        publicKey: base58ToBytes(signingWallet.activeWallet.address),
        publicKeyBase64: signingWallet.candidate.publicKeyBase64 ?? "",
        signatureBase64: nextSignatureBase64,
      });

      setSendSignatureBase64(nextSignatureBase64);
      setSendSubmitted(nextSubmitted);
      setBalance(
        mockGetCantonBalance({
          candidate: signingWallet.candidate,
          party: createdParty,
          submittedSend: nextSubmitted,
        }),
      );
    } catch (signError) {
      setError(readErrorMessage(signError, "Transfer send failed."));
    } finally {
      setSigningStep(null);
    }
  };

  return (
    <DemoShell
      error={error}
      step={step}
      onStepChange={setStep}
      boundary={
        <BoundaryPanel
          appId={maskAppId(appId)}
          mode={`Real Privy, ${formatSigningMode(signingMode)}`}
          balanceState={balance ? balance.totalBalance : "Not read"}
          partyState={createdParty ? "Created" : "Missing"}
          sendState={sendSubmitted ? "Submitted" : "Missing"}
          transferState={transferSubmitted ? "Created" : "Missing"}
          walletAddress={activeWallet?.address ?? null}
        />
      }
    >
      {step === "connect" ? (
        <ConnectPanel
          authenticated={authenticated}
          creatingWallet={creatingWallet}
          onCreateWallet={handleCreateWallet}
          onLogin={login}
          onLogout={handleLogout}
          publicKeyFingerprint={publicKeyFingerprint}
          ready={ready}
          userLabel={user?.id ?? null}
          walletAddress={activeWallet?.address ?? null}
          walletLabel={activeWallet?.standardWallet.name ?? null}
          walletsReady={walletsReady}
        />
      ) : step === "party" ? (
        <PartyPanel
          authenticated={authenticated}
          canRun={
            authenticated &&
            walletsReady &&
            signingStep === null &&
            !creatingWallet
          }
          creatingWallet={creatingWallet}
          createdParty={createdParty}
          onPartyPrefixChange={setPartyPrefix}
          onRun={createParty}
          onSigningModeChange={setSigningMode}
          onStepChange={setStep}
          partyPrefix={partyPrefix}
          prepared={partyPrepared}
          request={partyRequest}
          signatureBase64={partySignatureBase64}
          signing={signingStep === "party"}
          signingMode={signingMode}
          submitted={partySubmitted}
          walletAddress={activeWallet?.address ?? null}
          walletsReady={walletsReady}
        />
      ) : step === "transfer" ? (
        <TransferPanel
          authenticated={authenticated}
          canRun={
            authenticated &&
            Boolean(createdParty) &&
            walletsReady &&
            signingStep === null &&
            !creatingWallet
          }
          createdParty={createdParty}
          onRun={approveTransfer}
          onSigningModeChange={setSigningMode}
          onStepChange={setStep}
          prepared={transferPrepared}
          request={transferRequest}
          signatureBase64={transferSignatureBase64}
          signing={signingStep === "transfer"}
          signingMode={signingMode}
          submitted={transferSubmitted}
          walletAddress={activeWallet?.address ?? null}
          walletsReady={walletsReady}
        />
      ) : (
        <SendTransferPanel
          authenticated={authenticated}
          balance={balance}
          canRefreshBalance={
            authenticated &&
            Boolean(createdParty) &&
            walletsReady &&
            signingStep === null &&
            !creatingWallet
          }
          canRun={
            authenticated &&
            Boolean(createdParty) &&
            Boolean(balance) &&
            walletsReady &&
            signingStep === null &&
            !creatingWallet
          }
          checkingBalance={checkingBalance}
          createdParty={createdParty}
          onRefreshBalance={refreshBalance}
          onRun={sendTransfer}
          onSigningModeChange={setSigningMode}
          prepared={sendPrepared}
          request={sendRequest}
          signatureBase64={sendSignatureBase64}
          signing={signingStep === "send"}
          signingMode={signingMode}
          submitted={sendSubmitted}
          walletAddress={activeWallet?.address ?? null}
          walletsReady={walletsReady}
        />
      )}
    </DemoShell>
  );
}

function tryBuildPreparedOperation(
  build: () => PreparedOperation,
): PreparedOperation | null {
  try {
    return build();
  } catch {
    return null;
  }
}

function UnconfiguredDemo(): ReactElement {
  const [createdParty, setCreatedParty] = useState<CreatedParty | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [partyPrefix, setPartyPrefix] = useState("demo-party");
  const [partyPrepared, setPartyPrepared] = useState<PreparedOperation | null>(
    null,
  );
  const [partySignatureBase64, setPartySignatureBase64] = useState<
    string | null
  >(null);
  const [partySubmitted, setPartySubmitted] =
    useState<SubmittedOperation | null>(null);
  const [signingMode, setSigningMode] =
    useState<CantonPrivySigningMode>("prompt");
  const [step, setStep] = useState<DemoStep>("connect");
  const [transferPrepared, setTransferPrepared] =
    useState<PreparedOperation | null>(null);
  const [transferSignatureBase64, setTransferSignatureBase64] = useState<
    string | null
  >(null);
  const [transferSubmitted, setTransferSubmitted] =
    useState<SubmittedOperation | null>(null);
  const [balance, setBalance] = useState<MockBalanceSnapshot | null>(null);
  const [checkingBalance, setCheckingBalance] = useState(false);
  const [sendPrepared, setSendPrepared] = useState<PreparedOperation | null>(
    null,
  );
  const [sendSignatureBase64, setSendSignatureBase64] = useState<string | null>(
    null,
  );
  const [sendSubmitted, setSendSubmitted] = useState<SubmittedOperation | null>(
    null,
  );
  const [wallet, setWallet] = useState<LocalWalletState | null>(null);
  const partyRequest = useMemo(
    () =>
      wallet
        ? tryBuildPreparedOperation(() =>
            buildPartyPreparedOperation(partyPrefix, wallet.candidate),
          )
        : null,
    [partyPrefix, wallet],
  );
  const transferRequest = useMemo(
    () =>
      createdParty && wallet
        ? buildTransferPreparedOperation(createdParty, wallet.candidate)
        : null,
    [createdParty, wallet],
  );
  const sendRequest = useMemo(
    () =>
      createdParty && wallet && balance
        ? buildSendTransferPreparedOperation(
            createdParty,
            wallet.candidate,
            balance,
          )
        : null,
    [balance, createdParty, wallet],
  );

  const createLocalWallet = (): void => {
    const secretKey = ed25519.utils.randomSecretKey();
    const publicKey = ed25519.getPublicKey(secretKey);
    const publicKeyBase64 = bytesToBase64(publicKey);
    const solanaAddress = bytesToBase58(publicKey);
    const candidate: CantonPrivyWalletCandidate = {
      address: solanaAddress,
      chainType: "solana",
      label: "Local smoke-test wallet",
      publicKeyBase64,
      signHashHex: async (hashHex) =>
        bytesToBase64(ed25519.sign(hexToBytes(hashHex), secretKey)),
    };

    setWallet({
      candidate,
      publicKey,
      publicKeyBase64,
    });
    setCreatedParty(null);
    setPartyPrepared(null);
    setPartySignatureBase64(null);
    setPartySubmitted(null);
    setTransferPrepared(null);
    setTransferSignatureBase64(null);
    setTransferSubmitted(null);
    setBalance(null);
    setCheckingBalance(false);
    setSendPrepared(null);
    setSendSignatureBase64(null);
    setSendSubmitted(null);
    setError(null);
    setStep("party");
  };

  const createLocalParty = async (): Promise<void> => {
    if (!wallet) {
      setError("Create the local smoke-test wallet first.");
      return;
    }

    setPartySignatureBase64(null);
    setPartySubmitted(null);
    setCreatedParty(null);
    setTransferPrepared(null);
    setTransferSignatureBase64(null);
    setTransferSubmitted(null);
    setError(null);

    try {
      const preparedHash =
        partyRequest ??
        buildPartyPreparedOperation(partyPrefix, wallet.candidate);
      setPartyPrefix(extractPartyPrefix(preparedHash));
      setPartyPrepared(preparedHash);

      const nextSignatureBase64 = await wallet.candidate.signHashHex?.(
        preparedHash.preparedHashHex,
      );
      if (!nextSignatureBase64) {
        throw new Error("Local smoke-test wallet did not return a signature.");
      }

      const nextSubmitted = verifySubmittedOperation({
        prepared: preparedHash,
        publicKey: wallet.publicKey,
        publicKeyBase64: wallet.publicKeyBase64,
        signatureBase64: nextSignatureBase64,
      });

      setPartySignatureBase64(nextSignatureBase64);
      setPartySubmitted(nextSubmitted);
      setCreatedParty(
        mockCreatedParty({
          candidate: wallet.candidate,
          prepared: preparedHash,
          submitted: nextSubmitted,
        }),
      );
    } catch (partyError) {
      setError(readErrorMessage(partyError, "Party creation failed."));
    }
  };

  const approveLocalTransfer = async (): Promise<void> => {
    if (!wallet) {
      setError("Create the local smoke-test wallet first.");
      return;
    }
    if (!createdParty) {
      setError("Create a Canton party in Step 2 before approving transfers.");
      setStep("party");
      return;
    }

    setTransferSignatureBase64(null);
    setTransferSubmitted(null);
    setBalance(null);
    setSendPrepared(null);
    setSendSignatureBase64(null);
    setSendSubmitted(null);
    setError(null);

    const preparedHash =
      transferRequest ??
      buildTransferPreparedOperation(createdParty, wallet.candidate);
    setTransferPrepared(preparedHash);

    const nextSignatureBase64 = await wallet.candidate.signHashHex?.(
      preparedHash.preparedHashHex,
    );
    if (!nextSignatureBase64) {
      setError("Local smoke-test wallet did not return a signature.");
      return;
    }

    setTransferSignatureBase64(nextSignatureBase64);
    setTransferSubmitted(
      verifySubmittedOperation({
        prepared: preparedHash,
        publicKey: wallet.publicKey,
        publicKeyBase64: wallet.publicKeyBase64,
        signatureBase64: nextSignatureBase64,
      }),
    );
  };

  const refreshLocalBalance = (): void => {
    if (!wallet) {
      setError("Create the local smoke-test wallet first.");
      return;
    }
    if (!createdParty) {
      setError("Create a Canton party in Step 2 before reading balance.");
      setStep("party");
      return;
    }

    setCheckingBalance(true);
    setError(null);
    setBalance(
      mockGetCantonBalance({
        candidate: wallet.candidate,
        party: createdParty,
        submittedSend: sendSubmitted,
      }),
    );
    setCheckingBalance(false);
    setStep("send");
  };

  const sendLocalTransfer = async (): Promise<void> => {
    if (!wallet) {
      setError("Create the local smoke-test wallet first.");
      return;
    }
    if (!createdParty) {
      setError("Create a Canton party in Step 2 before sending transfers.");
      setStep("party");
      return;
    }

    const balanceBefore =
      balance ??
      mockGetCantonBalance({
        candidate: wallet.candidate,
        party: createdParty,
        submittedSend: sendSubmitted,
      });

    setBalance(balanceBefore);
    setSendSignatureBase64(null);
    setSendSubmitted(null);
    setError(null);

    const preparedHash =
      sendRequest ??
      buildSendTransferPreparedOperation(
        createdParty,
        wallet.candidate,
        balanceBefore,
      );
    setSendPrepared(preparedHash);

    const nextSignatureBase64 = await wallet.candidate.signHashHex?.(
      preparedHash.preparedHashHex,
    );
    if (!nextSignatureBase64) {
      setError("Local smoke-test wallet did not return a signature.");
      return;
    }

    const nextSubmitted = verifySubmittedOperation({
      prepared: preparedHash,
      publicKey: wallet.publicKey,
      publicKeyBase64: wallet.publicKeyBase64,
      signatureBase64: nextSignatureBase64,
    });

    setSendSignatureBase64(nextSignatureBase64);
    setSendSubmitted(nextSubmitted);
    setBalance(
      mockGetCantonBalance({
        candidate: wallet.candidate,
        party: createdParty,
        submittedSend: nextSubmitted,
      }),
    );
  };

  return (
    <DemoShell
      error={error}
      step={step}
      onStepChange={setStep}
      boundary={
        <BoundaryPanel
          appId="not configured"
          mode={`Local smoke test, ${formatSigningMode(signingMode)}`}
          balanceState={balance ? balance.totalBalance : "Not read"}
          partyState={createdParty ? "Created" : "Missing"}
          sendState={sendSubmitted ? "Submitted" : "Missing"}
          transferState={transferSubmitted ? "Created" : "Missing"}
          walletAddress={wallet?.candidate.address ?? null}
        />
      }
    >
      {step === "connect" ? (
        <section>
          <div className="panel-header">
            <span className="eyebrow">Configuration required</span>
            <h2>Set VITE_PRIVY_APP_ID for the Privy demo</h2>
          </div>
          <p className="panel-copy">
            The real demo uses Privy login, Solana embedded wallets, and Privy
            confirmation modals. This build is missing the public Privy App ID,
            so it cannot open Privy.
          </p>
          <div className="action-row">
            <button
              className="button primary"
              onClick={createLocalWallet}
              type="button"
            >
              Use local smoke test
            </button>
          </div>
          <div className="note">
            Add <code>VITE_PRIVY_APP_ID</code> to the GitHub Actions variables
            or secrets and to local <code>demo/.env.local</code> when testing
            the real overlay.
          </div>
        </section>
      ) : step === "party" ? (
        <PartyPanel
          authenticated={Boolean(wallet)}
          canRun={Boolean(wallet)}
          creatingWallet={false}
          createdParty={createdParty}
          onPartyPrefixChange={setPartyPrefix}
          onRun={createLocalParty}
          onSigningModeChange={setSigningMode}
          onStepChange={setStep}
          partyPrefix={partyPrefix}
          prepared={partyPrepared}
          request={partyRequest}
          signatureBase64={partySignatureBase64}
          signing={false}
          signingMode={signingMode}
          submitted={partySubmitted}
          walletAddress={wallet?.candidate.address ?? null}
          walletsReady={true}
        />
      ) : step === "transfer" ? (
        <TransferPanel
          authenticated={Boolean(wallet)}
          canRun={Boolean(wallet) && Boolean(createdParty)}
          createdParty={createdParty}
          onRun={approveLocalTransfer}
          onSigningModeChange={setSigningMode}
          onStepChange={setStep}
          prepared={transferPrepared}
          request={transferRequest}
          signatureBase64={transferSignatureBase64}
          signing={false}
          signingMode={signingMode}
          submitted={transferSubmitted}
          walletAddress={wallet?.candidate.address ?? null}
          walletsReady={true}
        />
      ) : (
        <SendTransferPanel
          authenticated={Boolean(wallet)}
          balance={balance}
          canRefreshBalance={Boolean(wallet) && Boolean(createdParty)}
          canRun={Boolean(wallet) && Boolean(createdParty) && Boolean(balance)}
          checkingBalance={checkingBalance}
          createdParty={createdParty}
          onRefreshBalance={refreshLocalBalance}
          onRun={sendLocalTransfer}
          onSigningModeChange={setSigningMode}
          prepared={sendPrepared}
          request={sendRequest}
          signatureBase64={sendSignatureBase64}
          signing={false}
          signingMode={signingMode}
          submitted={sendSubmitted}
          walletAddress={wallet?.candidate.address ?? null}
          walletsReady={true}
        />
      )}
    </DemoShell>
  );
}
