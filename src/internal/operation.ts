/**
 * Parsers for the prepared operation and receipt the backend returns. Not a package entry point. Browser-safe:
 * nothing here may import server code.
 */
import { z } from "zod";

import { CantonPrivyError } from "../core/errors.js";
import {
  PROTOCOL_VERSION,
  RPC_PROTOCOL,
  type CantonPrivyOperationReceipt,
  type CantonPrivyPreparedOperation,
} from "../core/wire.js";
import { copyHosting } from "./party-hosting.js";
import {
  MAX_BINDING_TOKEN_LENGTH,
  boundedIdentifierSchema,
  contextValueSchema,
  externalCallsSchema,
  fingerprintSchema,
  hostingSchema,
  payloadHexSchema,
  publicKeySchema,
  purposeSchema,
  timestampSchema,
} from "./schemas.js";

const cantonPrivyPreparedOperationSchema = z
  .object({
    protocol: z.literal(RPC_PROTOCOL),
    version: z.literal(PROTOCOL_VERSION),
    audience: boundedIdentifierSchema,
    operationId: boundedIdentifierSchema,
    requestId: boundedIdentifierSchema,
    purpose: purposeSchema,
    partyId: boundedIdentifierSchema,
    publicKeyDer: publicKeySchema,
    publicKeyFingerprint: fingerprintSchema,
    synchronizerId: boundedIdentifierSchema,
    payloadHex: payloadHexSchema,
    payloadBase64: z.string().trim().min(1).max(131_072),
    issuedAt: timestampSchema,
    expiresAt: timestampSchema,
    bindingToken: z.string().trim().min(1).max(MAX_BINDING_TOKEN_LENGTH),
    context: z.record(z.string(), contextValueSchema).optional(),
    externalCalls: externalCallsSchema.optional(),
    hosting: hostingSchema.optional(),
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
      publicKeyDer: parsed.publicKeyDer,
      publicKeyFingerprint: parsed.publicKeyFingerprint,
      synchronizerId: parsed.synchronizerId,
      payloadHex: parsed.payloadHex,
      payloadBase64: parsed.payloadBase64,
      issuedAt: parsed.issuedAt,
      expiresAt: parsed.expiresAt,
      bindingToken: parsed.bindingToken,
      ...(parsed.context ? { context: parsed.context } : {}),
      ...(parsed.externalCalls
        ? {
            externalCalls: Object.freeze(
              parsed.externalCalls.map((call) => Object.freeze({ ...call })),
            ),
          }
        : {}),
      ...(parsed.hosting ? { hosting: copyHosting(parsed.hosting) } : {}),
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
