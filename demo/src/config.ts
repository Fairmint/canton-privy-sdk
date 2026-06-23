import type { DemoStep } from "./types";

const PROVIDER_PARTY_FINGERPRINT =
  "1220f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5";
const SYNCHRONIZER_FINGERPRINT =
  "1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DSO_PARTY_FINGERPRINT =
  "1220dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const RECIPIENT_PARTY_FINGERPRINT =
  "1220b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7";
const SPLICE_AMULET_PACKAGE_ID =
  "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
const SPLICE_ROUND_PACKAGE_ID =
  "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
const CANTON_COIN_PACKAGE_ID =
  "7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c";

export const demoConfig = {
  cantonNetwork: "devnet",
  cantonCoinInstrumentId: "CantonCoin",
  providerPartyId: `fairmint-provider::${PROVIDER_PARTY_FINGERPRINT}`,
  provider: "5n",
  synchronizerId: `global-domain::${SYNCHRONIZER_FINGERPRINT}`,
} as const;

export const spliceDefaults = {
  amuletRulesContractId:
    "00a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
  amuletRulesTemplateId: `${SPLICE_AMULET_PACKAGE_ID}:Splice.AmuletRules:AmuletRules`,
  dsoPartyId: `DSO::${DSO_PARTY_FINGERPRINT}`,
  featuredAppRightContractId:
    "00b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
  inputAmuletContractId:
    "00c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3",
  openMiningRoundContractId:
    "00d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4",
  openMiningRoundTemplateId: `${SPLICE_ROUND_PACKAGE_ID}:Splice.Round:OpenMiningRound`,
  transferPreapprovalContractId:
    "00e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5",
  transferPreapprovalTemplateId: `${SPLICE_AMULET_PACKAGE_ID}:Splice.AmuletRules:TransferPreapproval`,
} as const;

export const sendTransferDefaults = {
  amount: "1.00 CC",
  contractId:
    "00f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6",
  memo: "Privy Canton demo transfer",
  receiverPartyId: `demo-recipient::${RECIPIENT_PARTY_FINGERPRINT}`,
  templateId: `${CANTON_COIN_PACKAGE_ID}:Splice.Amulet:TransferCommand`,
} as const;

export const stepOrder: readonly DemoStep[] = [
  "connect",
  "party",
  "transfer",
  "send",
];

export const stepLabels: Record<DemoStep, string> = {
  connect: "Privy session",
  party: "Create party",
  send: "Send transfer",
  transfer: "Pre-approve transfers",
};

export function stepDescription(step: DemoStep): string {
  if (step === "connect") return "Login and select the Solana signer.";
  if (step === "party") return "Sign the mocked party creation request.";
  if (step === "transfer") return "Create the Splice transfer preapproval.";
  return "Read balance, then sign and submit the mocked transfer.";
}
