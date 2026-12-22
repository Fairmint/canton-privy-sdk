/**
 * Zod schemas the root entry and the internal validators share. Not a package entry point.
 * Browser-safe: nothing here may import server code.
 */
import { isCantonHash } from "@fairmint/canton-protocol/party";
import { z } from "zod";

import {
  MAX_EXTERNAL_CALL_HEX_LENGTH,
  MAX_EXTERNAL_CALL_ID_LENGTH,
  MAX_EXTERNAL_CALLS,
  type CantonPrivyTopologyHosting,
} from "../core/wire.js";
import { isOnboardingHosting, isTopologyHosting } from "./party-hosting.js";

/**
 * Upper bound for an opaque binding token. The backend may carry its own signed state (for example a prepared Canton
 * transaction) in the token, so the bound is generous.
 */
export const MAX_BINDING_TOKEN_LENGTH = 1_048_576;
/**
 * The binding token's first part: `cpb1.<base64url JSON of { operation, state }>.<HMAC>`. The issuer writes it; the
 * browser's organization-ticket check reads the body (it cannot check the HMAC, which only the backend can).
 */
export const BINDING_TOKEN_PREFIX = "cpb1";

export const contextValueSchema = z.union([
  z.string(),
  z.number().finite(),
  z.boolean(),
  z.null(),
]);
export const boundedIdentifierSchema = z
  .string()
  .trim()
  .min(1)
  .max(256)
  .refine((value) => !/[\r\n]/u.test(value), "Must not contain CR or LF.");
export const publicKeySchema = z.string().trim().min(1).max(256);
export const fingerprintSchema = z
  .string()
  .trim()
  .refine(isCantonHash, "Expected a Canton SHA-256 fingerprint.");
export const payloadHexSchema = z
  .string()
  .trim()
  .min(2)
  .max(131_072)
  .regex(/^(?:[0-9a-fA-F]{2})+$/u, "Expected even-length hexadecimal bytes.");
export const timestampSchema = z.iso.datetime({ offset: true });
export const purposeSchema = z.enum([
  "external-party-topology",
  "interactive-submission",
]);

/** Bytes as canton-protocol writes them: lowercase hex, possibly empty, at most what an approval shows. */
const externalCallHexSchema = z
  .string()
  .max(MAX_EXTERNAL_CALL_HEX_LENGTH)
  .regex(/^(?:[0-9a-f]{2})*$/u, "Expected lowercase hexadecimal bytes.");
const externalCallIdSchema = z.string().min(1).max(MAX_EXTERNAL_CALL_ID_LENGTH);
/** A prepared operation's `externalCalls`: 1 to `MAX_EXTERNAL_CALLS` calls, each shown whole (never trimmed). */
export const externalCallsSchema = z
  .array(
    z
      .object({
        extensionId: externalCallIdSchema,
        functionId: externalCallIdSchema,
        config: externalCallHexSchema,
        input: externalCallHexSchema,
        output: externalCallHexSchema,
      })
      .strict(),
  )
  .min(1)
  .max(MAX_EXTERNAL_CALLS);

/** A prepared party's `hosting`: what an approval can show, and no host that could act without the party's key. */
export const hostingSchema = z.custom<CantonPrivyTopologyHosting>(
  (value) => isTopologyHosting(value) && isOnboardingHosting(value),
  "Expected a party's hosting.",
);
