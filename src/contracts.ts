import { z } from "zod";

const CANTON_CC_AMOUNT_PATTERN = /^(?:0|[1-9]\d{0,8})(?:\.\d{1,6})?$/;

export const cantonWalletJsonRecordSchema = z.record(z.string(), z.unknown());
export const cantonWalletProviderStringSchema = z
  .string()
  .trim()
  .min(1)
  .describe("Canton provider identifier selected by the integration.");
export const cantonWalletPublicKeyBase64Schema = z
  .string()
  .min(1)
  .describe("User-controlled Ed25519 public key as base64.");

export interface CreateCantonWalletRouteSchemasOptions<
  TProviderSchema extends z.ZodType<string> =
    typeof cantonWalletProviderStringSchema,
> {
  readonly providerSchema?: TProviderSchema;
  readonly providerTransferMaxAmount?: string;
  readonly providerTransferMaxAmountMessage?: string;
}

export function createCantonWalletCcAmountSchema(): z.ZodString {
  return z
    .string()
    .trim()
    .regex(
      CANTON_CC_AMOUNT_PATTERN,
      "CC amount must be a plain decimal string with up to 9 integer digits and 6 decimal places.",
    )
    .refine(
      (value) => Number(value) > 0,
      "CC amount must be greater than zero.",
    )
    .describe("CC amount as a bounded decimal string.");
}

export function createCantonWalletRouteSchemas<
  TProviderSchema extends z.ZodType<string> =
    typeof cantonWalletProviderStringSchema,
>(options: CreateCantonWalletRouteSchemasOptions<TProviderSchema> = {}) {
  const providerSchema =
    options.providerSchema ??
    (cantonWalletProviderStringSchema as unknown as TProviderSchema);
  const cantonCcAmountSchema = createCantonWalletCcAmountSchema();
  const providerTransferAmountSchema = createProviderTransferAmountSchema(
    cantonCcAmountSchema,
    options,
  );
  const descriptionSchema = z
    .string()
    .trim()
    .max(280)
    .transform((description) =>
      normalizeCantonWalletTransferDescription(description),
    )
    .optional()
    .describe("Optional transfer memo.");
  const partyPrefixSchema = z
    .string()
    .trim()
    .min(1)
    .max(80)
    .refine(
      (value) => !value.includes("::"),
      'Canton party prefix cannot include the reserved "::" separator.',
    );

  const externalPartyPrepareInputSchema = z.object({
    provider: providerSchema,
    partyName: partyPrefixSchema.describe(
      "Human-readable Canton party hint. The final party ID includes the key fingerprint.",
    ),
    publicKeyBase64: cantonWalletPublicKeyBase64Schema,
  });

  const externalPartySubmitInputSchema = z.object({
    provider: providerSchema,
    partyId: z
      .string()
      .min(1)
      .describe("External Canton party ID returned by prepare."),
    publicKeyBase64: cantonWalletPublicKeyBase64Schema,
    multiHashHex: z
      .string()
      .trim()
      .min(1)
      .describe("Hex-encoded multiHash returned by prepare."),
    synchronizerId: z
      .string()
      .min(1)
      .describe("Connected synchronizer returned by prepare."),
    topologyTransactions: z
      .array(z.string().min(1))
      .min(1)
      .describe("Unsigned topology transactions returned by prepare."),
    multiHashSignatureBase64: z
      .string()
      .min(1)
      .describe("User-approved Ed25519 signature over the prepare multiHash."),
    publicKeyFingerprint: z
      .string()
      .min(1)
      .optional()
      .describe("Fingerprint of the public key that signed the multiHash."),
  });

  const ccTransferPrepareInputSchema = z.object({
    provider: providerSchema,
    senderPartyId: z
      .string()
      .min(1)
      .describe("External Canton party sending CC."),
    receiverPartyId: z.string().min(1).describe("Canton party receiving CC."),
    amount: cantonCcAmountSchema,
    description: descriptionSchema,
    publicKeyBase64: cantonWalletPublicKeyBase64Schema,
  });

  const ccTransferSubmitInputSchema = z.object({
    provider: providerSchema,
    senderPartyId: z
      .string()
      .min(1)
      .describe("External Canton party that approved the transfer."),
    receiverPartyId: z.string().min(1).describe("Canton party receiving CC."),
    amount: cantonCcAmountSchema,
    description: descriptionSchema,
    publicKeyBase64: cantonWalletPublicKeyBase64Schema,
    publicKeyFingerprint: z
      .string()
      .min(1)
      .optional()
      .describe("Fingerprint of the public key that signed the transfer hash."),
    preparedTransaction: z
      .string()
      .min(1)
      .describe("Prepared CC transfer transaction blob."),
    preparedTransactionHashHex: z
      .string()
      .min(1)
      .describe("Prepared CC transfer transaction hash signed by the browser."),
    transferCommandContractIdPrefix: z
      .string()
      .min(1)
      .describe("TransferCommand contract ID prefix returned by prepare."),
    nonce: z
      .number()
      .int()
      .nonnegative()
      .describe("Transfer command nonce returned by prepare."),
    expiresAt: z
      .string()
      .min(1)
      .describe("Prepared transaction expiry returned by prepare."),
    prepareToken: z
      .string()
      .min(1)
      .describe("Server-signed token binding the prepared transfer."),
    signatureBase64: z
      .string()
      .min(1)
      .describe(
        "User-approved Ed25519 signature over the prepared transaction hash.",
      ),
  });

  const providerTransferPrepareInputSchema = z.object({
    provider: providerSchema,
    receiverPartyId: z
      .string()
      .min(1)
      .describe("External Canton party receiving provider CC."),
    amount: providerTransferAmountSchema,
    description: descriptionSchema,
    publicKeyBase64: cantonWalletPublicKeyBase64Schema,
  });

  const providerTransferSubmitInputSchema = z.object({
    provider: providerSchema,
    receiverPartyId: z
      .string()
      .min(1)
      .describe("External Canton party receiving provider CC."),
    amount: providerTransferAmountSchema,
    description: descriptionSchema,
    publicKeyBase64: cantonWalletPublicKeyBase64Schema,
    publicKeyFingerprint: z
      .string()
      .min(1)
      .optional()
      .describe(
        "Fingerprint of the public key that signed the provider-funded accept hash.",
      ),
    offerContractId: z
      .string()
      .min(1)
      .describe("Provider-created TransferOffer contract ID."),
    offerUpdateId: z
      .string()
      .min(1)
      .nullable()
      .describe(
        "Canton update ID for the provider-created offer, when reported.",
      ),
    commandId: z
      .string()
      .min(1)
      .describe("Command ID used for the prepared acceptance."),
    synchronizerId: z
      .string()
      .min(1)
      .describe("Synchronizer used for the prepared acceptance."),
    preparedTransaction: z
      .string()
      .min(1)
      .describe("Prepared TransferOffer_Accept transaction."),
    preparedTransactionHashHex: z
      .string()
      .min(1)
      .describe(
        "Prepared TransferOffer_Accept transaction hash signed by the browser.",
      ),
    hashingSchemeVersion: z
      .string()
      .min(1)
      .optional()
      .describe(
        "Hashing scheme version returned by interactive submission prepare.",
      ),
    prepareToken: z
      .string()
      .min(1)
      .describe(
        "Server-signed token binding the prepared provider-funded acceptance.",
      ),
    signatureBase64: z
      .string()
      .min(1)
      .describe(
        "User-approved Ed25519 signature over the prepared accept hash.",
      ),
  });

  const providerBalanceInputSchema = z.object({ provider: providerSchema });
  const walletPartiesInputSchema = z.object({
    provider: providerSchema,
    publicKeyBase64: cantonWalletPublicKeyBase64Schema,
    partyName: partyPrefixSchema
      .optional()
      .describe(
        "Optional exact Canton party prefix to check without scanning all parties.",
      ),
  });
  const activeContractsInputSchema = z.object({
    provider: providerSchema,
    partyId: z
      .string()
      .min(1)
      .describe("Canton party whose active contracts should be listed."),
    publicKeyBase64: cantonWalletPublicKeyBase64Schema,
    templateIds: z
      .array(z.string().min(1))
      .default([])
      .describe("Optional template IDs to filter server-side."),
    includeCreatedEventBlob: z
      .boolean()
      .default(true)
      .describe(
        "Whether the ledger response should include created event blobs.",
      ),
    limit: z
      .number()
      .int()
      .min(1)
      .max(200)
      .default(50)
      .describe("Maximum contracts to return after the snapshot resolves."),
  });
  const balanceInputSchema = z.object({
    provider: providerSchema,
    partyId: z
      .string()
      .min(1)
      .describe("External Canton party whose balance should be read."),
    publicKeyBase64: cantonWalletPublicKeyBase64Schema,
  });
  const connectedSynchronizersInputSchema = z.object({
    provider: providerSchema,
  });

  const sessionOutputSchema = z.object({
    userId: z
      .string()
      .describe("Application user resolved from the Privy bearer token."),
    privyId: z.string().describe("Privy DID resolved from the bearer token."),
    network: z.string().describe("Canton network selected by the integration."),
    provider: z
      .string()
      .describe("Canton provider selected for this bridge request."),
    canPrepareProviderTransfers: z
      .boolean()
      .describe(
        "Whether this authenticated user can create provider-funded CC offers.",
      ),
    validatorConfigured: z
      .boolean()
      .describe("Whether validator API credentials are available."),
  });
  const externalPartyPrepareOutputSchema = z.object({
    partyId: z.string().describe("Generated external Canton party ID."),
    publicKeyFingerprint: z
      .string()
      .describe("Fingerprint suffix extracted from the party ID."),
    multiHashHex: z
      .string()
      .describe("Hex-encoded multiHash that the user must sign."),
    synchronizerId: z
      .string()
      .describe("Provider-connected Canton synchronizer used for prepare."),
    topologyTransactions: z
      .array(z.string())
      .describe("Topology transactions to submit."),
    publicKeyFormat: z
      .string()
      .describe("Canton public key format sent to Ledger JSON API."),
    signingAlgorithmSpec: z
      .string()
      .describe("Canton signature algorithm expected for submit."),
  });
  const externalPartySubmitOutputSchema = z.object({
    partyId: z.string().describe("Allocated external Canton party ID."),
    raw: cantonWalletJsonRecordSchema.describe(
      "Raw external-party onboarding response.",
    ),
  });
  const ccTransferPrepareOutputSchema = z.object({
    senderPartyId: z.string().describe("External Canton party sending CC."),
    receiverPartyId: z.string().describe("Canton party receiving CC."),
    amount: cantonCcAmountSchema,
    description: z
      .string()
      .nullable()
      .describe("Optional memo for the transfer command."),
    preparedTransaction: z
      .string()
      .describe("Base64 prepared transaction for approval."),
    preparedTransactionHashHex: z
      .string()
      .describe("Hex hash the user must sign."),
    transferCommandContractIdPrefix: z
      .string()
      .describe("Prefix for the TransferCommand contract created by Canton."),
    nonce: z
      .number()
      .int()
      .nonnegative()
      .describe("Transfer command nonce used for prepare."),
    expiresAt: z.string().describe("Prepared transaction expiry timestamp."),
    prepareToken: z
      .string()
      .describe("Server-signed token binding the prepared transfer."),
    hashingDetails: z
      .string()
      .nullable()
      .describe("Verbose hashing details, when present."),
  });
  const ccTransferSubmitOutputSchema = z.object({
    senderPartyId: z
      .string()
      .describe("External Canton party that submitted the transfer."),
    updateId: z.string().describe("Canton update ID returned by submit."),
    raw: cantonWalletJsonRecordSchema.describe("Raw validator response."),
  });
  const providerTransferPrepareOutputSchema = z.object({
    sourcePartyId: z
      .string()
      .describe("Provider primary party that sent the CC."),
    receiverPartyId: z
      .string()
      .describe("External Canton party that can accept the CC."),
    amount: cantonCcAmountSchema,
    description: z
      .string()
      .nullable()
      .describe("Optional memo for the provider-funded transfer."),
    offerContractId: z
      .string()
      .describe("Provider-created TransferOffer contract ID."),
    offerUpdateId: z
      .string()
      .nullable()
      .describe("Canton update ID for the provider-created offer."),
    commandId: z
      .string()
      .describe("Command ID used for the prepared acceptance."),
    synchronizerId: z
      .string()
      .describe("Synchronizer used for the prepared acceptance."),
    preparedTransaction: z
      .string()
      .describe("Base64 prepared TransferOffer_Accept transaction."),
    preparedTransactionHashHex: z
      .string()
      .describe("Hex hash the user must sign."),
    hashingSchemeVersion: z
      .string()
      .describe("Hashing scheme version for the prepared acceptance."),
    prepareToken: z
      .string()
      .describe("Server-signed token binding the prepared acceptance."),
    sourceBalanceBefore: z
      .unknown()
      .describe("Provider wallet balance read before submit."),
    sourceBalanceAfter: z
      .unknown()
      .nullable()
      .describe("Provider wallet balance after offer create."),
    raw: cantonWalletJsonRecordSchema.describe(
      "Raw SDK responses from provider-funded prepare.",
    ),
  });
  const providerTransferSubmitOutputSchema = z.object({
    sourcePartyId: z
      .string()
      .describe("Provider primary party that sent the CC."),
    receiverPartyId: z
      .string()
      .describe("External Canton party that accepted the CC."),
    amount: cantonCcAmountSchema,
    description: z
      .string()
      .nullable()
      .describe("Optional memo for the provider-funded transfer."),
    offerContractId: z
      .string()
      .describe("Provider-created TransferOffer contract ID."),
    offerUpdateId: z
      .string()
      .nullable()
      .describe("Canton update ID for the provider-created offer."),
    acceptUpdateId: z
      .string()
      .describe("Canton update ID for the user-approved acceptance."),
    updateId: z
      .string()
      .describe("Alias of acceptUpdateId for summary/link compatibility."),
    sourceBalanceAfter: z
      .unknown()
      .nullable()
      .describe("Provider wallet balance after acceptance."),
    raw: cantonWalletJsonRecordSchema.describe(
      "Raw SDK response from provider-funded acceptance.",
    ),
  });
  const providerBalanceOutputSchema = z.object({
    sourcePartyId: z
      .string()
      .describe("Provider primary party that funds demo transfers."),
    fetchedAt: z
      .string()
      .describe("ISO timestamp when the balance response was fetched."),
    raw: z.unknown().describe("Raw Validator API wallet balance response."),
  });
  const walletPartySourceSchema = z.enum(["stored", "canton", "stored+canton"]);
  const walletPartiesOutputSchema = z.object({
    publicKeyFingerprint: z
      .string()
      .describe("Deterministic fingerprint for the selected key."),
    parties: z
      .array(
        z.object({
          partyId: z.string().describe("External Canton party ID."),
          publicKeyFingerprint: z
            .string()
            .describe("Fingerprint suffix extracted from partyId."),
          source: walletPartySourceSchema.describe(
            "Where the integration found this party.",
          ),
          createdAt: z
            .string()
            .nullable()
            .describe("Stored creation timestamp, when available."),
        }),
      )
      .describe("Recovered Canton parties for this Privy-linked public key."),
    lookupError: z
      .string()
      .nullable()
      .describe(
        "Non-fatal Canton lookup failure; stored parties may still be returned.",
      ),
  });
  const activeContractsOutputSchema = z.object({
    contracts: z
      .array(z.unknown())
      .describe("Raw Ledger JSON API active contract entries."),
  });
  const balanceOutputSchema = z.object({
    partyId: z
      .string()
      .describe("External Canton party whose balance was read."),
    fetchedAt: z
      .string()
      .describe("ISO timestamp when the balance response was fetched."),
    raw: z.unknown().describe("Raw balance response."),
  });
  const connectedSynchronizersOutputSchema = z.object({
    synchronizerId: z
      .string()
      .nullable()
      .describe("First synchronizer ID parsed from the response."),
    raw: z.unknown().describe("Raw connected synchronizers response."),
  });

  return {
    activeContractsInputSchema,
    activeContractsOutputSchema,
    balanceInputSchema,
    balanceOutputSchema,
    cantonCcAmountSchema,
    ccTransferPrepareInputSchema,
    ccTransferPrepareOutputSchema,
    ccTransferSubmitInputSchema,
    ccTransferSubmitOutputSchema,
    connectedSynchronizersInputSchema,
    connectedSynchronizersOutputSchema,
    externalPartyPrepareInputSchema,
    externalPartyPrepareOutputSchema,
    externalPartySubmitInputSchema,
    externalPartySubmitOutputSchema,
    providerBalanceInputSchema,
    providerBalanceOutputSchema,
    providerSchema,
    providerTransferPrepareInputSchema,
    providerTransferPrepareOutputSchema,
    providerTransferSubmitInputSchema,
    providerTransferSubmitOutputSchema,
    sessionOutputSchema,
    walletPartiesInputSchema,
    walletPartiesOutputSchema,
    walletPartySourceSchema,
  };
}

export type CantonWalletRouteSchemas = ReturnType<
  typeof createCantonWalletRouteSchemas
>;
export type CantonWalletProvider = z.infer<
  CantonWalletRouteSchemas["providerSchema"]
>;
export type CantonProvider = CantonWalletProvider;
export type CantonWalletSessionResult = z.infer<
  CantonWalletRouteSchemas["sessionOutputSchema"]
>;
export type CantonConnectedSynchronizersResult = z.infer<
  CantonWalletRouteSchemas["connectedSynchronizersOutputSchema"]
>;
export type CantonExternalPartyPrepareInput = z.infer<
  CantonWalletRouteSchemas["externalPartyPrepareInputSchema"]
>;
export type CantonExternalPartyPrepareResult = z.infer<
  CantonWalletRouteSchemas["externalPartyPrepareOutputSchema"]
>;
export type CantonExternalPartySubmitInput = z.infer<
  CantonWalletRouteSchemas["externalPartySubmitInputSchema"]
>;
export type CantonExternalPartySubmitResult = z.infer<
  CantonWalletRouteSchemas["externalPartySubmitOutputSchema"]
>;
export type CantonCcTransferPrepareInput = z.infer<
  CantonWalletRouteSchemas["ccTransferPrepareInputSchema"]
>;
export type CantonCcTransferPrepareResult = z.infer<
  CantonWalletRouteSchemas["ccTransferPrepareOutputSchema"]
>;
export type CantonCcTransferSubmitInput = z.infer<
  CantonWalletRouteSchemas["ccTransferSubmitInputSchema"]
>;
export type CantonCcTransferSubmitResult = z.infer<
  CantonWalletRouteSchemas["ccTransferSubmitOutputSchema"]
>;
export type CantonProviderTransferPrepareInput = z.infer<
  CantonWalletRouteSchemas["providerTransferPrepareInputSchema"]
>;
export type CantonProviderTransferPrepareResult = z.infer<
  CantonWalletRouteSchemas["providerTransferPrepareOutputSchema"]
>;
export type CantonProviderTransferSubmitInput = z.infer<
  CantonWalletRouteSchemas["providerTransferSubmitInputSchema"]
>;
export type CantonProviderTransferSubmitResult = z.infer<
  CantonWalletRouteSchemas["providerTransferSubmitOutputSchema"]
>;
export type CantonProviderBalanceInput = z.infer<
  CantonWalletRouteSchemas["providerBalanceInputSchema"]
>;
export type CantonProviderBalanceResult = z.infer<
  CantonWalletRouteSchemas["providerBalanceOutputSchema"]
>;
export type CantonWalletParty = z.infer<
  CantonWalletRouteSchemas["walletPartiesOutputSchema"]
>["parties"][number];
export type CantonWalletPartiesInput = z.infer<
  CantonWalletRouteSchemas["walletPartiesInputSchema"]
>;
export type CantonWalletPartiesResult = z.infer<
  CantonWalletRouteSchemas["walletPartiesOutputSchema"]
>;
export type CantonActiveContractsInput = z.infer<
  CantonWalletRouteSchemas["activeContractsInputSchema"]
>;
export type CantonActiveContractsResult = z.infer<
  CantonWalletRouteSchemas["activeContractsOutputSchema"]
>;
export type CantonBalanceInput = z.infer<
  CantonWalletRouteSchemas["balanceInputSchema"]
>;
export type CantonBalanceResult = z.infer<
  CantonWalletRouteSchemas["balanceOutputSchema"]
>;

export function normalizeCantonWalletTransferDescription(
  description: string | null | undefined,
): string | undefined {
  const normalized = description?.trim();
  return normalized ? normalized : undefined;
}

function createProviderTransferAmountSchema(
  cantonCcAmountSchema: z.ZodString,
  options: CreateCantonWalletRouteSchemasOptions<z.ZodType<string>>,
) {
  if (!options.providerTransferMaxAmount) return cantonCcAmountSchema;
  const maxAmount = cantonCcAmountSchema.parse(
    options.providerTransferMaxAmount,
  );
  const maxAmountMicros = parseCantonWalletCcAmountMicros(maxAmount);
  return cantonCcAmountSchema
    .refine(
      (value) => parseCantonWalletCcAmountMicros(value) <= maxAmountMicros,
      options.providerTransferMaxAmountMessage ??
        `Provider-funded CC offers are capped at ${options.providerTransferMaxAmount} CC.`,
    )
    .describe("Provider-funded CC offer amount capped by the integration.");
}

function parseCantonWalletCcAmountMicros(value: string): bigint {
  if (!CANTON_CC_AMOUNT_PATTERN.test(value)) {
    throw new Error("Expected a CC amount with up to 6 decimal places.");
  }
  const [whole = "0", fraction = ""] = value.split(".");
  return BigInt(whole) * 1_000_000n + BigInt(fraction.padEnd(6, "0"));
}
