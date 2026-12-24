/**
 * React hooks over `@privy-io/react-auth`: `useCantonPrivy` (login, the user's `canton` wallet, the party and the
 * CIP-0103 provider) and `useConfirmQueue` (the approval dialog). Needs the optional peers `react` and
 * `@privy-io/react-auth`.
 */

"use client";

// ---- developer experience ----
export { useCantonPrivy, useConfirmQueue } from "./react/hooks.js";
export type {
  CantonPrivySnapshot,
  CantonPrivyApprovalRequest,
  CantonPrivyHookOnboardOptions,
  UseCantonPrivyOptions,
  UseCantonPrivyResult,
  UseConfirmQueueResult,
} from "./browser/session/hooks.js";
export type { CantonPrivyAdapterSession } from "./browser/provider-adapter.js";
