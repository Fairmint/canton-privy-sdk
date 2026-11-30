/**
 * Parsers for the prepared operation and receipt the backend returns. Not a package entry point. Browser-safe:
 * nothing here may import server code.
 */
import { z } from "zod";

import { CantonPrivyError } from "../core/errors.js";
import type {
  CantonPrivyOperationReceipt,
  CantonPrivyPreparedOperation,
} from "../core/wire.js";
import {
  CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH,
  boundedIdentifierSchema,
  contextValueSchema,
  fingerprintSchema,
  payloadHexSchema,
  publicKeySchema,
  purposeSchema,
  timestampSchema,
} from "./schemas.js";

const cantonPrivyPreparedOperationSchema = z
  .object({
    protocol: z.literal("canton-privy"),
    version: z.literal(1),
    audience: boundedIdentifierSchema,
    operationId: boundedIdentifierSchema,
    requestId: boundedIdentifierSchema,
    purpose: purposeSchema,
    partyId: boundedIdentifierSchema,
    publicKeyBase64: publicKeySchema,
    publicKeyFingerprint: fingerprintSchema,
    synchronizerId: boundedIdentifierSchema,
    payloadHex: payloadHexSchema,
    payloadBase64: z.string().trim().min(1).max(131_072),
    issuedAt: timestampSchema,
    expiresAt: timestampSchema,
    bindingToken: z
      .string()
      .trim()
      .min(1)
      .max(CANTON_PRIVY_MAX_BINDING_TOKEN_LENGTH),
    context: z.record(z.string(), contextValueSchema).optional(),
  })
  .strict();

const cantonPrivyOperationReceiptSchema = z
  .object({
    operationId: boundedIdentifierSchema,
    requestId: boundedIdentifierSchema,
    partyId: boundedIdentifierSchema,
    outcome: z.enum(["created", "already-existed"]),
    completedAt: timestampSchema,
    result: z.unknown().optional(),
  })
  .strict();

export function parseCantonPrivyPreparedOperation(
  value: unknown,
): CantonPrivyPreparedOperation {
  try {
    const parsed = cantonPrivyPreparedOperationSchema.parse(value);
    return {
      protocol: parsed.protocol,
      version: parsed.version,
      audience: parsed.audience,
      operationId: parsed.operationId,
      requestId: parsed.requestId,
      purpose: parsed.purpose,
      partyId: parsed.partyId,
      publicKeyBase64: parsed.publicKeyBase64,
      publicKeyFingerprint: parsed.publicKeyFingerprint,
      synchronizerId: parsed.synchronizerId,
      payloadHex: parsed.payloadHex,
      payloadBase64: parsed.payloadBase64,
      issuedAt: parsed.issuedAt,
      expiresAt: parsed.expiresAt,
      bindingToken: parsed.bindingToken,
      ...(parsed.context ? { context: parsed.context } : {}),
    };
  } catch (cause) {
    throw new CantonPrivyError(
      "TRANSPORT_INVALID_RESPONSE",
      "transport",
      "The backend returned an invalid prepared Canton operation.",
      { cause },
    );
  }
}

export function parseCantonPrivyOperationReceipt(
  value: unknown,
): CantonPrivyOperationReceipt {
  try {
    return cantonPrivyOperationReceiptSchema.parse(value);
  } catch (cause) {
    throw new CantonPrivyError(
      "TRANSPORT_INVALID_RESPONSE",
      "transport",
      "The backend returned an invalid Canton operation receipt.",
      { cause },
    );
  }
}
