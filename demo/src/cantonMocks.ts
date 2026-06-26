import { ed25519 } from "@noble/curves/ed25519.js";

import {
  base64ToBytes,
  buildCantonPartyId,
  bytesToHex,
  bytesToBase64,
  deriveCantonEd25519PublicKeyFingerprint,
  ed25519PublicKeyToDerX509Base64,
  hashCantonAuthorizationPayload,
  hexToBytes,
  type CantonPrivyWalletCandidate,
} from "@fairmint/canton-privy-sdk";

import { demoConfig, sendTransferDefaults, spliceDefaults } from "./config";
import type {
  CreatedParty,
  MockBalanceSnapshot,
  MockTransferInstruction,
  PreparedOperation,
  SubmittedOperation,
} from "./types";

const CANTON_EXTERNAL_KEY_FORMAT =
  "CRYPTO_KEY_FORMAT_DER_X509_SUBJECT_PUBLIC_KEY_INFO";
const CANTON_SIGNING_ALGORITHM = "SIGNING_ALGORITHM_SPEC_ED25519";
const CANTON_HASHING_SCHEME_VERSION = "HASHING_SCHEME_VERSION_V2";

function buildPartyPreparedOperation(
  partyPrefix: string,
  candidate: CantonPrivyWalletCandidate,
): PreparedOperation {
  const normalizedPartyPrefix = sanitizePartyPrefix(partyPrefix);
  const publicKeyBase64 = candidate.publicKeyBase64 ?? "";
  const publicKeyFingerprint =
    deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64);
  const partyId = buildCantonPartyId(
    normalizedPartyPrefix,
    publicKeyFingerprint,
  );
  const topologyTransactions = [
    buildMockPreparedTransactionBase64({
      action: "external-party-topology-authorize",
      partyId,
      publicKeyBase64: ed25519PublicKeyToDerX509Base64(publicKeyBase64),
      publicKeyFormat: CANTON_EXTERNAL_KEY_FORMAT,
      synchronizerId: demoConfig.synchronizerId,
    }),
  ];
  const preparePayload = {
    action: "external-party-create",
    network: demoConfig.cantonNetwork,
    partyHint: normalizedPartyPrefix,
    partyId,
    provider: demoConfig.provider,
    providerPartyId: demoConfig.providerPartyId,
    publicKeyBase64,
    publicKeyFingerprint,
    publicKeyFormat: CANTON_EXTERNAL_KEY_FORMAT,
    signingAlgorithmSpec: CANTON_SIGNING_ALGORITHM,
    solanaAddress: candidate.address,
    synchronizerId: demoConfig.synchronizerId,
    topologyTransactions,
  };
  const multiHashHex = toCantonSha256MultihashHex(
    hashCantonAuthorizationPayload({
      payload: preparePayload,
      purpose: "canton-external-party-create-demo",
    }),
  );

  return {
    operationTitle: "Prepared party creation",
    partyId,
    payload: {
      ...preparePayload,
      multiHashHex,
    },
    preparedAt: new Date().toISOString(),
    preparedHashHex: multiHashHex,
  };
}

function extractPartyPrefix(prepared: PreparedOperation): string {
  const partyHint = prepared.payload.partyHint;
  return typeof partyHint === "string" ? partyHint : "demo-party";
}

function buildTransferPreparedOperation(
  party: CreatedParty,
  candidate: CantonPrivyWalletCandidate,
): PreparedOperation {
  const publicKeyBase64 = candidate.publicKeyBase64 ?? "";
  const publicKeyFingerprint =
    deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64);
  const expiresAt = buildPreapprovalExpiresAt();
  const validFrom = new Date().toISOString();
  const preparedTransaction = buildMockPreparedTransactionBase64({
    action: "external-party-setup-proposal-accept",
    partyId: party.partyId,
    setupProposalContractId:
      spliceDefaults.externalPartySetupProposalContractId,
    synchronizerId: demoConfig.synchronizerId,
  });
  const preparedTransactionHashHex = hashCantonAuthorizationPayload({
    payload: {
      partyId: party.partyId,
      preparedTransaction,
      setupProposalContractId:
        spliceDefaults.externalPartySetupProposalContractId,
    },
    purpose: "splice-external-party-setup-proposal-accept-demo",
  });
  const payload = {
    action: "splice-external-party-setup-proposal-accept",
    network: demoConfig.cantonNetwork,
    partyId: party.partyId,
    provider: demoConfig.provider,
    publicKeyBase64,
    publicKeyFingerprint,
    preparedTransaction,
    preparedTransactionHashHex,
    validatorRoutes: {
      createProposal: "/api/validator/v0/admin/external-party/setup-proposal",
      lookupPreapproval:
        "/api/validator/v0/scan-proxy/transfer-preapproval/by-party/:partyId",
      prepareAccept:
        "/api/validator/v0/admin/external-party/setup-proposal/prepare-accept",
      submitAccept:
        "/api/validator/v0/admin/external-party/setup-proposal/submit-accept",
    },
    createSetupProposalRequest: {
      user_party_id: party.partyId,
    },
    setupProposalContract: {
      contract_id: spliceDefaults.externalPartySetupProposalContractId,
      domain_id: demoConfig.synchronizerId,
      template_id: spliceDefaults.externalPartySetupProposalTemplateId,
      payload: {
        provider: demoConfig.providerPartyId,
        user: party.partyId,
      },
    },
    prepareAcceptRequest: {
      contract_id: spliceDefaults.externalPartySetupProposalContractId,
      user_party_id: party.partyId,
      verbose_hashing: false,
    },
    prepareAcceptResponse: {
      hashing_details: null,
      transaction: preparedTransaction,
      tx_hash: preparedTransactionHashHex,
    },
    submitAcceptRequest: {
      submission: {
        party_id: party.partyId,
        public_key: bytesToHex(base64ToBytes(publicKeyBase64)),
        signed_tx_hash: "hex-encoded Privy signature over tx_hash",
        transaction: preparedTransaction,
      },
    },
    signerAddress: candidate.address,
    createdTransferPreapproval: {
      contract: {
        contract_id: spliceDefaults.transferPreapprovalContractId,
        created_event_blob: "mock-transfer-preapproval-created-event-blob",
        template_id: spliceDefaults.transferPreapprovalTemplateId,
      },
      domain_id: demoConfig.synchronizerId,
      payload: {
        dso: spliceDefaults.dsoPartyId,
        expiresAt,
        provider: demoConfig.providerPartyId,
        receiver: party.partyId,
        validFrom,
      },
    },
    synchronizerId: demoConfig.synchronizerId,
  };

  return {
    operationTitle: "Prepared receive preapproval",
    partyId: party.partyId,
    payload,
    preparedAt: new Date().toISOString(),
    preparedHashHex: preparedTransactionHashHex,
  };
}

function buildSendTransferPreparedOperation(
  party: CreatedParty,
  candidate: CantonPrivyWalletCandidate,
  balanceBefore: MockBalanceSnapshot,
): PreparedOperation {
  const publicKeyBase64 = candidate.publicKeyBase64 ?? "";
  const transfer = buildMockSendTransferInstruction(party);
  const transferExpiresAt = new Date(Date.now() + 60 * 60 * 1000).toISOString();
  const transferAmount = parseCcDisplayAmount(sendTransferDefaults.amount);
  const nonce = 0;
  const preparedTransaction = buildMockPreparedTransactionBase64({
    action: "transfer-preapproval-send",
    amount: sendTransferDefaults.amount,
    description: sendTransferDefaults.memo,
    expiresAt: transferExpiresAt,
    nonce,
    receiverPartyId: sendTransferDefaults.receiverPartyId,
    senderPartyId: party.partyId,
    transferCommandContractIdPrefix: sendTransferDefaults.contractId,
  });
  const preparedTransactionHashHex = hashCantonAuthorizationPayload({
    payload: {
      amount: sendTransferDefaults.amount,
      nonce,
      preparedTransaction,
      receiverPartyId: sendTransferDefaults.receiverPartyId,
      senderPartyId: party.partyId,
      transferCommandContractIdPrefix: sendTransferDefaults.contractId,
    },
    purpose: "canton-coin-transfer-prepared-transaction-demo",
  });
  const payload = {
    action: "splice-transfer-preapproval-send",
    balanceBefore,
    network: demoConfig.cantonNetwork,
    partyId: party.partyId,
    provider: demoConfig.provider,
    publicKeyBase64,
    publicKeyFingerprint:
      deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
    sdkCalls: [
      {
        import: "@fairmint/canton-node-sdk",
        name: "prepareExternalPartyCcTransfer",
        validatorMethod: "prepareTransferPreapprovalSend",
      },
      {
        import: "@fairmint/canton-node-sdk",
        name: "submitExternalPartyCcTransfer",
        validatorMethod: "submitTransferPreapprovalSend",
      },
    ],
    signerAddress: candidate.address,
    splicePrepareRequest: {
      amount: transferAmount,
      description: sendTransferDefaults.memo,
      expires_at: transferExpiresAt,
      nonce,
      receiver_party_id: sendTransferDefaults.receiverPartyId,
      sender_party_id: party.partyId,
      verbose_hashing: false,
    },
    splicePrepareResponse: {
      hashing_scheme_version: CANTON_HASHING_SCHEME_VERSION,
      transaction: preparedTransaction,
      transfer_command_contract_id_prefix: sendTransferDefaults.contractId,
      tx_hash: preparedTransactionHashHex,
    },
    spliceSubmitRequest: {
      submission: {
        party_id: party.partyId,
        public_key: bytesToHex(base64ToBytes(publicKeyBase64)),
        signed_tx_hash: "hex-encoded Privy signature over tx_hash",
        transaction: preparedTransaction,
      },
    },
    synchronizerId: demoConfig.synchronizerId,
    transfer,
    transferPreapprovalLookup: {
      transfer_preapproval: {
        contract: {
          contract_id: spliceDefaults.receiverTransferPreapprovalContractId,
          created_event_blob: "mock-receiver-preapproval-created-event-blob",
          payload: {
            dso: spliceDefaults.dsoPartyId,
            expiresAt: buildPreapprovalExpiresAt(),
            provider: demoConfig.providerPartyId,
            receiver: sendTransferDefaults.receiverPartyId,
            validFrom: new Date().toISOString(),
          },
          template_id: spliceDefaults.transferPreapprovalTemplateId,
        },
        domain_id: demoConfig.synchronizerId,
      },
    },
  };

  return {
    operationTitle: "Prepared Splice transfer send",
    partyId: party.partyId,
    payload,
    preparedAt: new Date().toISOString(),
    preparedHashHex: preparedTransactionHashHex,
  };
}

function buildMockSendTransferInstruction(
  party: CreatedParty | null,
): MockTransferInstruction {
  return {
    amount: sendTransferDefaults.amount,
    contractId: sendTransferDefaults.contractId,
    instrumentId: demoConfig.cantonCoinInstrumentId,
    memo: sendTransferDefaults.memo,
    receiverPartyId: sendTransferDefaults.receiverPartyId,
    templateId: sendTransferDefaults.templateId,
    transferPreapprovalContractId:
      spliceDefaults.receiverTransferPreapprovalContractId,
    ...(party ? { senderPartyId: party.partyId } : {}),
  };
}

function mockGetCantonBalance({
  candidate,
  party,
  submittedSend,
}: {
  readonly candidate: CantonPrivyWalletCandidate;
  readonly party: CreatedParty;
  readonly submittedSend: SubmittedOperation | null;
}): MockBalanceSnapshot {
  const openingUnlocked = 125;
  const sentAmount = submittedSend
    ? parseCcDisplayAmount(sendTransferDefaults.amount)
    : 0;
  const unlockedBalance = formatCcDisplayAmount(openingUnlocked - sentAmount);
  const lockedBalance = "0.00 CC";
  const unlockedAmount = formatCcAmount(openingUnlocked - sentAmount);
  const lockedAmount = "0.000000";
  const fetchedAt = new Date().toISOString();

  return {
    fetchedAt,
    lockedBalance,
    partyId: party.partyId,
    raw: {
      fetchedAt,
      partyId: party.partyId,
      publicKeyBase64: candidate.publicKeyBase64 ?? "",
      route: "/api/validator/v0/admin/external-party/balance",
      balance: {
        effective_unlocked_qty: unlockedAmount,
        locked_qty: lockedAmount,
        total_qty: unlockedAmount,
      },
      sdkCall: {
        import: "@fairmint/canton-node-sdk",
        name: "validatorClient.getExternalPartyBalance",
        params: {
          partyId: party.partyId,
        },
      },
      tokens: [
        {
          instrumentId: {
            admin: spliceDefaults.dsoPartyId,
            id: demoConfig.cantonCoinInstrumentId,
          },
          lockedUtxos: [],
          totalLockedBalance: lockedAmount,
          totalBalance: unlockedAmount,
          totalUnlockedBalance: unlockedAmount,
          unlockedUtxos: [
            {
              amount: unlockedAmount,
              contractId: spliceDefaults.inputAmuletContractId,
              synchronizerId: demoConfig.synchronizerId,
            },
          ],
        },
      ],
    },
    totalBalance: unlockedBalance,
    unlockedBalance,
  };
}

function mockCreatedParty({
  candidate,
  prepared,
  submitted,
}: {
  readonly candidate: CantonPrivyWalletCandidate;
  readonly prepared: PreparedOperation;
  readonly submitted: SubmittedOperation;
}): CreatedParty {
  return {
    createdAt: submitted.acceptedAt,
    partyId: prepared.partyId,
    providerPartyId: demoConfig.providerPartyId,
    publicKeyFingerprint: deriveCantonEd25519PublicKeyFingerprint(
      candidate.publicKeyBase64 ?? "",
    ),
    signerAddress: candidate.address,
    synchronizerId: demoConfig.synchronizerId,
    updateId: submitted.updateId,
  };
}

function verifySubmittedOperation({
  prepared,
  publicKey,
  publicKeyBase64,
  signatureBase64,
}: {
  readonly prepared: PreparedOperation;
  readonly publicKey: Uint8Array;
  readonly publicKeyBase64: string;
  readonly signatureBase64: string;
}): SubmittedOperation {
  const signature = base64ToBytes(signatureBase64);
  const message = hexToBytes(prepared.preparedHashHex);
  const verified = ed25519.verify(signature, message, publicKey);
  return {
    acceptedAt: new Date().toISOString(),
    checks: [
      { label: "Prepared hash", value: "Received" },
      { label: "Signature", value: signatureBase64 },
      { label: "Public key", value: publicKeyBase64 },
      { label: "Verification", value: verified ? "Passed" : "Failed" },
    ],
    updateId: `demo-update-${prepared.preparedHashHex.slice(0, 16)}`,
    verified,
  };
}

function sanitizePartyPrefix(value: string): string {
  const normalized = value.trim().replace(/\s+/g, "-");
  if (normalized.includes("::")) {
    throw new Error(
      'Party ID prefix cannot include the reserved "::" separator.',
    );
  }
  return normalized || "demo-party";
}

function parseCcDisplayAmount(value: string): number {
  return Number(value.replace(/\s*CC$/i, ""));
}

function formatCcDisplayAmount(value: number): string {
  return `${value.toFixed(2)} CC`;
}

function formatCcAmount(value: number): string {
  return value.toFixed(6);
}

function buildPreapprovalExpiresAt(): string {
  const expiresAt = new Date();
  expiresAt.setFullYear(expiresAt.getFullYear() + 1);
  return expiresAt.toISOString();
}

function toCantonSha256MultihashHex(hashHex: string): string {
  const normalizedHashHex = hashHex.toLowerCase().replace(/^0x/, "");
  return normalizedHashHex.startsWith("1220")
    ? normalizedHashHex
    : `1220${normalizedHashHex}`;
}

function buildMockPreparedTransactionBase64(
  payload: Record<string, unknown>,
): string {
  return bytesToBase64(new TextEncoder().encode(JSON.stringify(payload)));
}

export {
  buildMockSendTransferInstruction,
  buildPartyPreparedOperation,
  buildSendTransferPreparedOperation,
  buildTransferPreparedOperation,
  extractPartyPrefix,
  mockCreatedParty,
  mockGetCantonBalance,
  verifySubmittedOperation,
};
