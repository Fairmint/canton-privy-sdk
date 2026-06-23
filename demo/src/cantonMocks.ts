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
  const expiresAt = buildPreapprovalExpiresAt();
  const preparedTransaction = buildMockPreparedTransactionBase64({
    action: "create-transfer-preapproval",
    expiresAt,
    partyId: party.partyId,
    synchronizerId: demoConfig.synchronizerId,
    transferPreapprovalContractId: spliceDefaults.transferPreapprovalContractId,
  });
  const preparedTransactionHashHex = hashCantonAuthorizationPayload({
    payload: {
      partyId: party.partyId,
      preparedTransaction,
      transferPreapprovalContractId:
        spliceDefaults.transferPreapprovalContractId,
    },
    purpose: "splice-transfer-preapproval-prepared-transaction-demo",
  });
  const payload = {
    action: "splice-transfer-preapproval-create",
    network: demoConfig.cantonNetwork,
    partyId: party.partyId,
    provider: demoConfig.provider,
    publicKeyBase64,
    publicKeyFingerprint:
      deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
    preparedTransaction,
    preparedTransactionHashHex,
    sdkCall: {
      import: "@fairmint/canton-node-sdk",
      name: "preApproveTransfers",
      params: {
        receiverPartyId: party.partyId,
      },
    },
    signerAddress: candidate.address,
    spliceCommand: {
      commands: [
        {
          ExerciseCommand: {
            choice: "AmuletRules_CreateTransferPreapproval",
            choiceArgument: {
              context: {
                amuletRules: spliceDefaults.amuletRulesContractId,
                context: {
                  featuredAppRight: spliceDefaults.featuredAppRightContractId,
                  issuingMiningRounds: [],
                  openMiningRound: spliceDefaults.openMiningRoundContractId,
                  validatorRights: [],
                },
              },
              expectedDso: spliceDefaults.dsoPartyId,
              expiresAt,
              inputs: [
                {
                  tag: "InputAmulet",
                  value: spliceDefaults.inputAmuletContractId,
                },
              ],
              provider: party.partyId,
              receiver: party.partyId,
            },
            contractId: spliceDefaults.amuletRulesContractId,
            templateId: spliceDefaults.amuletRulesTemplateId,
          },
        },
      ],
      actAs: [party.partyId],
      commandId: `create-preapproval-${party.partyId}`,
      disclosedContracts: [
        {
          contractId: spliceDefaults.amuletRulesContractId,
          createdEventBlob: "mock-amulet-rules-created-event-blob",
          synchronizerId: demoConfig.synchronizerId,
          templateId: spliceDefaults.amuletRulesTemplateId,
        },
        {
          contractId: spliceDefaults.openMiningRoundContractId,
          createdEventBlob: "mock-open-mining-round-created-event-blob",
          synchronizerId: demoConfig.synchronizerId,
          templateId: spliceDefaults.openMiningRoundTemplateId,
        },
      ],
    },
    createdTransferPreapproval: {
      contractId: spliceDefaults.transferPreapprovalContractId,
      domainId: demoConfig.synchronizerId,
      templateId: spliceDefaults.transferPreapprovalTemplateId,
      payload: {
        dso: spliceDefaults.dsoPartyId,
        expiresAt,
        lastRenewedAt: new Date().toISOString(),
        provider: party.partyId,
        receiver: party.partyId,
        validFrom: new Date().toISOString(),
      },
    },
    synchronizerId: demoConfig.synchronizerId,
  };

  return {
    operationTitle: "Prepared Splice transfer preapproval",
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
        hashing_scheme_version: CANTON_HASHING_SCHEME_VERSION,
        party_id: party.partyId,
        public_key: bytesToHex(base64ToBytes(publicKeyBase64)),
        signed_tx_hash: "Privy signature over tx_hash",
        transaction: preparedTransaction,
      },
    },
    synchronizerId: demoConfig.synchronizerId,
    transfer,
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
            admin: demoConfig.providerPartyId,
            id: demoConfig.cantonCoinInstrumentId,
          },
          lockedBalance: lockedAmount,
          totalBalance: unlockedAmount,
          totalUnlockedBalance: unlockedAmount,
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
