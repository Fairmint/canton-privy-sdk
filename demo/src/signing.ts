import {
  base64ToBytes,
  type CantonPrivySigningMode,
  type CantonPrivySigningUiOptionsOverride,
} from "@fairmint/canton-privy-sdk";

function demoSigningUiOptions(
  signingMode: CantonPrivySigningMode,
  action: string,
): CantonPrivySigningUiOptionsOverride {
  return signingMode === "auto"
    ? {
        buttonText: "Sign",
        description: `Sign ${action} with the logged-in Privy wallet, without opening the wallet confirmation UI.`,
        showWalletUIs: false,
        title: "Auto-sign Canton action",
      }
    : {
        buttonText: "Approve",
        description: `Approve ${action} in Privy's wallet confirmation UI.`,
        showWalletUIs: true,
        title: "Approve Canton action",
      };
}

function formatSigningMode(signingMode: CantonPrivySigningMode): string {
  return signingMode === "auto" ? "auto-sign" : "standard prompt";
}

function normalizeSignatureResult(result: unknown): Uint8Array {
  const directBytes = bytesFromUnknown(result);
  if (directBytes) return directBytes;
  if (result && typeof result === "object" && "signature" in result) {
    const signature = (result as { readonly signature: unknown }).signature;
    const signatureBytes = bytesFromUnknown(signature);
    if (signatureBytes) return signatureBytes;
  }

  throw new Error("Privy returned an unsupported signature format.");
}

function bytesFromUnknown(value: unknown): Uint8Array | null {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (Array.isArray(value) && value.every((item) => Number.isInteger(item))) {
    return new Uint8Array(value as number[]);
  }
  if (typeof value === "string") {
    try {
      return base64ToBytes(value);
    } catch {
      return null;
    }
  }
  return null;
}

export { demoSigningUiOptions, formatSigningMode, normalizeSignatureResult };
