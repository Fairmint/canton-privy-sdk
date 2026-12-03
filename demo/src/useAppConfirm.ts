import { useCallback, useEffect, useRef, useState } from "react";

import type { CantonPrivySigningIntent } from "@fairmint/canton-privy-sdk";
import type { CantonPrivyAppConfirm } from "@fairmint/canton-privy-sdk/browser";

interface PendingConfirmInternal {
  readonly id: number;
  readonly intent: CantonPrivySigningIntent;
  readonly resolve: (confirmed: boolean) => void;
}

/**
 * One counter for the page: a confirmation's id is never reused, even by a remounted hook, so a dialog keyed or bound by
 * it never answers another request.
 */
let lastConfirmId = 0;

/** The app's confirmation the dialog shows: answer it by this `id`. */
export interface PendingConfirm {
  readonly id: number;
  readonly intent: CantonPrivySigningIntent;
}

export interface AppConfirm {
  /** The wallet's `appConfirm`: opens the app's dialog and resolves with the user's answer. */
  readonly confirm: CantonPrivyAppConfirm;
  readonly pendingConfirm: PendingConfirm | null;
  /**
   * The dialog's answer for the confirmation it rendered, by that confirmation's `id`. An id that is not the open
   * confirmation's (one already answered, aborted or cancelled) does nothing, so a late click on a closed request never
   * answers the next one.
   */
  readonly answerConfirm: (id: number, confirmed: boolean) => void;
  /** Closes the open dialog: it answers false. */
  readonly cancelPending: () => void;
}

/**
 * The app's own approval dialog, the only consent to every signature: Privy shows no UI for a `canton` raw-hash
 * signature, live or simulated. One request at a time: a second one while one is open is declined. It resolves false
 * (4001) on Cancel, abort or unmount and never throws, which would be reported as a signing failure rather than the user
 * declining.
 */
export function useAppConfirm(): AppConfirm {
  const [pendingConfirm, setPendingConfirm] =
    useState<PendingConfirmInternal | null>(null);
  const pendingConfirmRef = useRef<PendingConfirmInternal | null>(null);

  /** Settles this confirmation and closes it, only while it is the open one. Never throws. */
  const settleConfirm = useCallback(
    (pending: PendingConfirmInternal, confirmed: boolean) => {
      if (pendingConfirmRef.current !== pending) return;
      pendingConfirmRef.current = null;
      setPendingConfirm(null);
      pending.resolve(confirmed === true);
    },
    [],
  );

  const answerConfirm = useCallback(
    (id: number, confirmed: boolean) => {
      const pending = pendingConfirmRef.current;
      if (pending === null || pending.id !== id) return;
      settleConfirm(pending, confirmed);
    },
    [settleConfirm],
  );

  const cancelPending = useCallback(() => {
    const open = pendingConfirmRef.current;
    if (open) settleConfirm(open, false);
  }, [settleConfirm]);

  useEffect(() => cancelPending, [cancelPending]);

  const confirm: CantonPrivyAppConfirm = useCallback(
    (intent, { signal }) => {
      if (pendingConfirmRef.current || signal.aborted) {
        return Promise.resolve(false);
      }
      return new Promise<boolean>((resolve) => {
        const pending: PendingConfirmInternal = {
          id: ++lastConfirmId,
          intent,
          resolve,
        };
        pendingConfirmRef.current = pending;
        setPendingConfirm(pending);
        signal.addEventListener("abort", () => settleConfirm(pending, false), {
          once: true,
        });
      });
    },
    [settleConfirm],
  );

  return {
    confirm,
    pendingConfirm: pendingConfirm
      ? { id: pendingConfirm.id, intent: pendingConfirm.intent }
      : null,
    answerConfirm,
    cancelPending,
  };
}
