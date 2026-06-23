import type { DemoStep } from "./types";

export const demoConfig = {
  cantonNetwork: "demo-devnet",
  cantonCoinInstrumentId: "CantonCoin",
  providerPartyId: "FairmintProvider::1220demo-provider",
  provider: "demo-validator",
  synchronizerId: "global-domain::1220demo-synchronizer",
} as const;

export const spliceDefaults = {
  amuletRulesContractId: "amulet-rules-001::mock-splice-amulet-rules",
  amuletRulesTemplateId: "#splice-amulet:Splice.AmuletRules:AmuletRules",
  dsoPartyId: "DSO::1220demo-dso",
  featuredAppRightContractId: "featured-app-right-001::mock-featured-app-right",
  inputAmuletContractId: "amulet-001::mock-preapproval-funding-amulet",
  openMiningRoundContractId: "open-round-001::mock-open-mining-round",
  openMiningRoundTemplateId: "#splice-amulet:Splice.Round:OpenMiningRound",
  transferPreapprovalContractId:
    "transfer-preapproval-001::mock-splice-transfer-preapproval",
  transferPreapprovalTemplateId:
    "#splice-amulet:Splice.AmuletRules:TransferPreapproval",
} as const;

export const sendTransferDefaults = {
  amount: "5.00 CC",
  contractId: "transfer-command-001::mock-canton-coin-send",
  memo: "Demo outbound Canton Coin transfer",
  receiverPartyId: "demo-recipient::1220demo-recipient",
  templateId: "CantonCoin.TransferCommand:Create",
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
