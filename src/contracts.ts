import { z } from "zod";

const CANTON_CC_AMOUNT_PATTERN = /^(?:0|[1-9]\d{0,8})(?:\.\d{1,6})?$/;
const CANTON_HEX_STRING_PATTERN = /^(?:[0-9a-fA-F]{2})+$/;
const CANTON_BASE64_VALUE_PATTERN = /^[A-Za-z0-9+/_-]+={0,2}$/;

export const cantonWalletJsonRecordSchema = z.record(z.string(), z.unknown());
export const cantonWalletProviderStringSchema =
  createCantonWalletNonEmptyStringSchema(
    "Canton provider identifier selected by the integration.",
  );
export const cantonWalletPublicKeyBase64Schema =
  createCantonWalletBase64StringSchema(
    "User-controlled Ed25519 public key as base64.",
  );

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
  const partyIdSchema = createCantonWalletNonEmptyStringSchema(
    "External Canton party ID.",
  );
  const publicKeyFingerprintSchema = createCantonWalletHexStringSchema(
    "Canton Ed25519 public-key fingerprint.",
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
    partyId: partyIdSchema.describe(
      "External Canton party ID returned by prepare.",
    ),
    publicKeyBase64: cantonWalletPublicKeyBase64Schema,
    multiHashHex: createCantonWalletHexStringSchema(
      "Hex-encoded multiHash returned by prepare.",
    ),
    synchronizerId: createCantonWalletNonEmptyStringSchema(
      "Connected synchronizer returned by prepare.",
    ),
    topologyTransactions: z
      .array(
        createCantonWalletNonEmptyStringSchema(
          "Unsigned topology transaction returned by prepare.",
        ),
      )
      .min(1)
      .describe("Unsigned topology transactions returned by prepare."),
    multiHashSignatureBase64: createCantonWalletBase64StringSchema(
      "User-approved Ed25519 signature over the prepare multiHash.",
    ),
    publicKeyFingerprint: publicKeyFingerprintSchema
      .optional()
      .describe("Fingerprint of the public key that signed the multiHash."),
  });

  const ccTransferPrepareInputSchema = z.object({
    provider: providerSchema,
    senderPartyId: partyIdSchema.describe("External Canton party sending CC."),
    receiverPartyId: createCantonWalletNonEmptyStringSchema(
      "Canton party receiving CC.",
    ),
    amount: cantonCcAmountSchema,
    description: descriptionSchema,
    publicKeyBase64: cantonWalletPublicKeyBase64Schema,
  });

  const ccTransferSubmitInputSchema = z.object({
    provider: providerSchema,
    senderPartyId: partyIdSchema.describe(
      "External Canton party that approved the transfer.",
    ),
    receiverPartyId: createCantonWalletNonEmptyStringSchema(
      "Canton party receiving CC.",
    ),
    amount: cantonCcAmountSchema,
    description: descriptionSchema,
    publicKeyBase64: cantonWalletPublicKeyBase64Schema,
    publicKeyFingerprint: publicKeyFingerprintSchema
      .optional()
      .describe("Fingerprint of the public key that signed the transfer hash."),
    preparedTransaction: createCantonWalletBase64StringSchema(
      "Prepared CC transfer transaction blob.",
    ),
    preparedTransactionHashHex: createCantonWalletHexStringSchema(
      "Prepared CC transfer transaction hash signed by the browser.",
    ),
    transferCommandContractIdPrefix: createCantonWalletNonEmptyStringSchema(
      "TransferCommand contract ID prefix returned by prepare.",
    ),
    nonce: z
      .number()
      .int()
      .nonnegative()
      .describe("Transfer command nonce returned by prepare."),
    expiresAt: createCantonWalletNonEmptyStringSchema(
      "Prepared transaction expiry returned by prepare.",
    ),
    prepareToken: createCantonWalletNonEmptyStringSchema(
      "Server-signed token binding the prepared transfer.",
    ),
    signatureBase64: createCantonWalletBase64StringSchema(
      "User-approved Ed25519 signature over the prepared transaction hash.",
    ),
  });

  const providerTransferPrepareInputSchema = z.object({
    provider: providerSchema,
    receiverPartyId: partyIdSchema.describe(
      "External Canton party receiving provider CC.",
    ),
    amount: providerTransferAmountSchema,
    description: descriptionSchema,
    publicKeyBase64: cantonWalletPublicKeyBase64Schema,
  });

  const providerTransferSubmitInputSchema = z.object({
    provider: providerSchema,
    receiverPartyId: partyIdSchema.describe(
      "External Canton party receiving provider CC.",
    ),
    amount: providerTransferAmountSchema,
    description: descriptionSchema,
    publicKeyBase64: cantonWalletPublicKeyBase64Schema,
    publicKeyFingerprint: publicKeyFingerprintSchema
      .optional()
      .describe(
        "Fingerprint of the public key that signed the provider-funded accept hash.",
      ),
    offerContractId: createCantonWalletNonEmptyStringSchema(
      "Provider-created TransferOffer contract ID.",
    ),
    offerUpdateId: createCantonWalletNonEmptyStringSchema(
      "Canton update ID for the provider-created offer.",
    )
      .nullable()
      .describe(
        "Canton update ID for the provider-created offer, when reported.",
      ),
    commandId: createCantonWalletNonEmptyStringSchema(
      "Command ID used for the prepared acceptance.",
    ),
    synchronizerId: createCantonWalletNonEmptyStringSchema(
      "Synchronizer used for the prepared acceptance.",
    ),
    preparedTransaction: createCantonWalletBase64StringSchema(
      "Prepared TransferOffer_Accept transaction.",
    ),
    preparedTransactionHashHex: createCantonWalletHexStringSchema(
      "Prepared TransferOffer_Accept transaction hash signed by the browser.",
    ),
    hashingSchemeVersion: createCantonWalletNonEmptyStringSchema(
      "Hashing scheme version returned by interactive submission prepare.",
    )
      .optional()
      .describe(
        "Hashing scheme version returned by interactive submission prepare.",
      ),
    prepareToken: createCantonWalletNonEmptyStringSchema(
      "Server-signed token binding the prepared provider-funded acceptance.",
    ),
    signatureBase64: createCantonWalletBase64StringSchema(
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
    partyId: partyIdSchema.describe(
      "Canton party whose active contracts should be listed.",
    ),
    publicKeyBase64: cantonWalletPublicKeyBase64Schema,
    templateIds: z
      .array(
        createCantonWalletNonEmptyStringSchema(
          "Ledger template ID to filter server-side.",
        ),
      )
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
    partyId: partyIdSchema.describe(
      "External Canton party whose balance should be read.",
    ),
    publicKeyBase64: cantonWalletPublicKeyBase64Schema,
  });
  const transferPreapprovalPrepareInputSchema = balanceInputSchema;
  const transferPreapprovalSubmitInputSchema =
    transferPreapprovalPrepareInputSchema.extend({
      publicKeyFingerprint: publicKeyFingerprintSchema
        .optional()
        .describe(
          "Fingerprint of the public key that signed the setup-proposal hash.",
        ),
      setupProposalContractId: createCantonWalletNonEmptyStringSchema(
        "ExternalPartySetupProposal contract ID.",
      ),
      preparedTransaction: createCantonWalletBase64StringSchema(
        "Prepared setup-proposal acceptance blob.",
      ),
      preparedTransactionHashHex: createCantonWalletHexStringSchema(
        "Prepared setup-proposal acceptance hash signed by the browser.",
      ),
      signatureBase64: createCantonWalletBase64StringSchema(
        "User-approved Ed25519 signature over the prepared acceptance hash.",
      ),
    });
  const connectedSynchronizersInputSchema = z.object({
    provider: providerSchema,
  });

  const sessionOutputSchema = z.object({
    userId: createCantonWalletNonEmptyStringSchema(
      "Application user resolved from the Privy bearer token.",
    ).describe("Application user resolved from the Privy bearer token."),
    privyId: createCantonWalletNonEmptyStringSchema(
      "Privy DID resolved from the bearer token.",
    ),
    network: createCantonWalletNonEmptyStringSchema(
      "Canton network selected by the integration.",
    ),
    provider: createCantonWalletNonEmptyStringSchema(
      "Canton provider selected for this bridge request.",
    ).describe("Canton provider selected for this bridge request."),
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
    partyId: partyIdSchema.describe("Generated external Canton party ID."),
    publicKeyFingerprint: publicKeyFingerprintSchema.describe(
      "Fingerprint suffix extracted from the party ID.",
    ),
    multiHashHex: createCantonWalletHexStringSchema(
      "Hex-encoded multiHash that the user must sign.",
    ).describe("Hex-encoded multiHash that the user must sign."),
    synchronizerId: createCantonWalletNonEmptyStringSchema(
      "Provider-connected Canton synchronizer used for prepare.",
    ).describe("Provider-connected Canton synchronizer used for prepare."),
    topologyTransactions: z
      .array(
        createCantonWalletNonEmptyStringSchema(
          "Topology transaction to submit.",
        ),
      )
      .min(1)
      .describe("Topology transactions to submit."),
    publicKeyFormat: createCantonWalletNonEmptyStringSchema(
      "Canton public key format sent to Ledger JSON API.",
    ).describe("Canton public key format sent to Ledger JSON API."),
    signingAlgorithmSpec: createCantonWalletNonEmptyStringSchema(
      "Canton signature algorithm expected for submit.",
    ).describe("Canton signature algorithm expected for submit."),
  });
  const externalPartySubmitOutputSchema = z.object({
    partyId: partyIdSchema.describe("Allocated external Canton party ID."),
    raw: cantonWalletJsonRecordSchema.describe(
      "Raw external-party onboarding response.",
    ),
  });
  const ccTransferPrepareOutputSchema = z.object({
    senderPartyId: partyIdSchema.describe("External Canton party sending CC."),
    receiverPartyId: createCantonWalletNonEmptyStringSchema(
      "Canton party receiving CC.",
    ),
    amount: cantonCcAmountSchema,
    description: z
      .string()
      .trim()
      .nullable()
      .describe("Optional memo for the transfer command."),
    preparedTransaction: createCantonWalletBase64StringSchema(
      "Base64 prepared transaction for approval.",
    ).describe("Base64 prepared transaction for approval."),
    preparedTransactionHashHex: createCantonWalletHexStringSchema(
      "Hex hash the user must sign.",
    ).describe("Hex hash the user must sign."),
    transferCommandContractIdPrefix: createCantonWalletNonEmptyStringSchema(
      "Prefix for the TransferCommand contract created by Canton.",
    ).describe("Prefix for the TransferCommand contract created by Canton."),
    nonce: z
      .number()
      .int()
      .nonnegative()
      .describe("Transfer command nonce used for prepare."),
    expiresAt: createCantonWalletNonEmptyStringSchema(
      "Prepared transaction expiry timestamp.",
    ),
    prepareToken: createCantonWalletNonEmptyStringSchema(
      "Server-signed token binding the prepared transfer.",
    ).describe("Server-signed token binding the prepared transfer."),
    hashingDetails: createCantonWalletNonEmptyStringSchema(
      "Verbose hashing details, when present.",
    )
      .nullable()
      .describe("Verbose hashing details, when present."),
  });
  const ccTransferSubmitOutputSchema = z.object({
    senderPartyId: partyIdSchema.describe(
      "External Canton party that submitted the transfer.",
    ),
    updateId: createCantonWalletNonEmptyStringSchema(
      "Canton update ID returned by submit.",
    ),
    raw: cantonWalletJsonRecordSchema.describe("Raw validator response."),
  });
  const providerTransferPrepareOutputSchema = z.object({
    sourcePartyId: partyIdSchema.describe(
      "Provider primary party that sent the CC.",
    ),
    receiverPartyId: partyIdSchema.describe(
      "External Canton party that can accept the CC.",
    ),
    amount: cantonCcAmountSchema,
    description: z
      .string()
      .trim()
      .nullable()
      .describe("Optional memo for the provider-funded transfer."),
    offerContractId: createCantonWalletNonEmptyStringSchema(
      "Provider-created TransferOffer contract ID.",
    ).describe("Provider-created TransferOffer contract ID."),
    offerUpdateId: createCantonWalletNonEmptyStringSchema(
      "Canton update ID for the provider-created offer.",
    )
      .nullable()
      .describe("Canton update ID for the provider-created offer."),
    commandId: createCantonWalletNonEmptyStringSchema(
      "Command ID used for the prepared acceptance.",
    ).describe("Command ID used for the prepared acceptance."),
    synchronizerId: createCantonWalletNonEmptyStringSchema(
      "Synchronizer used for the prepared acceptance.",
    ).describe("Synchronizer used for the prepared acceptance."),
    preparedTransaction: createCantonWalletBase64StringSchema(
      "Base64 prepared TransferOffer_Accept transaction.",
    ).describe("Base64 prepared TransferOffer_Accept transaction."),
    preparedTransactionHashHex: createCantonWalletHexStringSchema(
      "Hex hash the user must sign.",
    ).describe("Hex hash the user must sign."),
    hashingSchemeVersion: createCantonWalletNonEmptyStringSchema(
      "Hashing scheme version for the prepared acceptance.",
    ).describe("Hashing scheme version for the prepared acceptance."),
    prepareToken: createCantonWalletNonEmptyStringSchema(
      "Server-signed token binding the prepared acceptance.",
    ).describe("Server-signed token binding the prepared acceptance."),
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
    sourcePartyId: partyIdSchema.describe(
      "Provider primary party that sent the CC.",
    ),
    receiverPartyId: partyIdSchema.describe(
      "External Canton party that accepted the CC.",
    ),
    amount: cantonCcAmountSchema,
    description: z
      .string()
      .trim()
      .nullable()
      .describe("Optional memo for the provider-funded transfer."),
    offerContractId: createCantonWalletNonEmptyStringSchema(
      "Provider-created TransferOffer contract ID.",
    ).describe("Provider-created TransferOffer contract ID."),
    offerUpdateId: createCantonWalletNonEmptyStringSchema(
      "Canton update ID for the provider-created offer.",
    )
      .nullable()
      .describe("Canton update ID for the provider-created offer."),
    acceptUpdateId: createCantonWalletNonEmptyStringSchema(
      "Canton update ID for the user-approved acceptance.",
    ).describe("Canton update ID for the user-approved acceptance."),
    updateId: createCantonWalletNonEmptyStringSchema(
      "Alias of acceptUpdateId for summary/link compatibility.",
    ).describe("Alias of acceptUpdateId for summary/link compatibility."),
    sourceBalanceAfter: z
      .unknown()
      .nullable()
      .describe("Provider wallet balance after acceptance."),
    raw: cantonWalletJsonRecordSchema.describe(
      "Raw SDK response from provider-funded acceptance.",
    ),
  });
  const providerBalanceOutputSchema = z.object({
    sourcePartyId: partyIdSchema.describe(
      "Provider primary party that funds demo transfers.",
    ),
    fetchedAt: createCantonWalletNonEmptyStringSchema(
      "ISO timestamp when the balance response was fetched.",
    ).describe("ISO timestamp when the balance response was fetched."),
    raw: z.unknown().describe("Raw Validator API wallet balance response."),
  });
  const walletPartySourceSchema = z.enum(["stored", "canton", "stored+canton"]);
  const walletPartiesOutputSchema = z.object({
    publicKeyFingerprint: publicKeyFingerprintSchema.describe(
      "Deterministic fingerprint for the selected key.",
    ),
    parties: z
      .array(
        z.object({
          partyId: partyIdSchema.describe("External Canton party ID."),
          publicKeyFingerprint: publicKeyFingerprintSchema.describe(
            "Fingerprint suffix extracted from partyId.",
          ),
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
    partyId: partyIdSchema.describe(
      "External Canton party whose balance was read.",
    ),
    fetchedAt: createCantonWalletNonEmptyStringSchema(
      "ISO timestamp when the balance response was fetched.",
    ).describe("ISO timestamp when the balance response was fetched."),
    raw: z.unknown().describe("Raw balance response."),
  });
  const transferPreapprovalPrepareOutputSchema = z.object({
    partyId: partyIdSchema.describe(
      "External Canton party that will receive direct transfers.",
    ),
    publicKeyFingerprint: publicKeyFingerprintSchema.describe(
      "Fingerprint suffix extracted from the party ID.",
    ),
    setupProposalContractId: createCantonWalletNonEmptyStringSchema(
      "ExternalPartySetupProposal contract ID to accept.",
    )
      .nullable()
      .describe(
        "ExternalPartySetupProposal contract ID to accept, when prepare is needed.",
      ),
    alreadyPreapproved: z
      .boolean()
      .describe(
        "Whether this party already has a TransferPreapproval contract.",
      ),
    transferPreapprovalContractId: createCantonWalletNonEmptyStringSchema(
      "Existing TransferPreapproval contract ID.",
    )
      .nullable()
      .describe(
        "Existing TransferPreapproval contract ID, when one is already present.",
      ),
    preparedTransaction: createCantonWalletBase64StringSchema(
      "Base64 prepared setup-proposal acceptance transaction for approval.",
    )
      .nullable()
      .describe(
        "Base64 prepared setup-proposal acceptance transaction for approval.",
      ),
    preparedTransactionHashHex: createCantonWalletHexStringSchema(
      "Hex hash the user must sign.",
    )
      .nullable()
      .describe("Hex hash the user must sign."),
    hashingDetails: createCantonWalletNonEmptyStringSchema(
      "Verbose hashing details, when present.",
    )
      .nullable()
      .describe("Verbose hashing details, when present."),
    raw: z.unknown().describe("Raw validator setup-proposal response."),
  });
  const transferPreapprovalSubmitOutputSchema = z.object({
    partyId: partyIdSchema.describe(
      "External Canton party that accepted the setup proposal.",
    ),
    transferPreapprovalContractId: createCantonWalletNonEmptyStringSchema(
      "Created TransferPreapproval contract ID.",
    ),
    updateId: createCantonWalletNonEmptyStringSchema(
      "Canton update ID returned by submit.",
    ),
    raw: z
      .unknown()
      .describe("Raw validator setup-proposal acceptance response."),
  });
  const connectedSynchronizersOutputSchema = z.object({
    synchronizerId: createCantonWalletNonEmptyStringSchema(
      "First synchronizer ID parsed from the response.",
    )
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
    transferPreapprovalPrepareInputSchema,
    transferPreapprovalPrepareOutputSchema,
    transferPreapprovalSubmitInputSchema,
    transferPreapprovalSubmitOutputSchema,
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
export type CantonTransferPreapprovalPrepareInput = z.infer<
  CantonWalletRouteSchemas["transferPreapprovalPrepareInputSchema"]
>;
export type CantonTransferPreapprovalPrepareResult = z.infer<
  CantonWalletRouteSchemas["transferPreapprovalPrepareOutputSchema"]
>;
export type CantonTransferPreapprovalSubmitInput = z.infer<
  CantonWalletRouteSchemas["transferPreapprovalSubmitInputSchema"]
>;
export type CantonTransferPreapprovalSubmitResult = z.infer<
  CantonWalletRouteSchemas["transferPreapprovalSubmitOutputSchema"]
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

function createCantonWalletNonEmptyStringSchema(
  description: string,
): z.ZodString {
  return z.string().trim().min(1).describe(description);
}

function createCantonWalletHexStringSchema(description: string): z.ZodString {
  return createCantonWalletNonEmptyStringSchema(description).regex(
    CANTON_HEX_STRING_PATTERN,
    "Expected an even-length hex string.",
  );
}

function createCantonWalletBase64StringSchema(
  description: string,
): z.ZodString {
  return createCantonWalletNonEmptyStringSchema(description).regex(
    CANTON_BASE64_VALUE_PATTERN,
    "Expected a base64 or base64url-encoded string.",
  );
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
