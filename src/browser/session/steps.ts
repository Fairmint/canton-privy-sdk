/** The session's steps: list, recover, choose and create a party, each run under the write latch. */

import type {
  CantonPrivyPartyDiscovery,
  CantonPrivyPartyResult,
} from "../../core/party.js";
import { privyCantonWalletPublicKeyDer } from "../../core/privy-keys.js";
import {
  cantonPrivyCreatePartyBlocker,
  type CantonPrivyPartyHintError,
  type CantonPrivyPartyPolicy,
  preferredCantonPrivyParty,
} from "../../internal/party-choice.js";
import { hasSurroundingWhitespace } from "../../internal/identifier.js";
import type { CantonPrivyPartyLookup } from "../../provider/onboarding.js";
import type { PrivyCantonBrowserWallet } from "../user-wallet.js";
import type { SessionContext } from "./context.js";
import {
  rememberedHint,
  rememberHint,
  sync,
  sessionUserWallet,
} from "./contexts.js";
import {
  authenticated,
  choices,
  currentFingerprint,
  phase,
  publish,
  selectedWallet,
} from "./derived.js";
import {
  DONE,
  FAILED,
  keepUnlisted,
  refused,
  Superseded,
  SUPERSEDED,
} from "./helpers.js";
import type {
  CantonPrivySessionChoice,
  CantonPrivySessionContext,
  CantonPrivySessionPartyChoice,
  CantonPrivySessionRefusal,
  CantonPrivySessionResult,
  CantonPrivySessionStep,
} from "./types.js";

/** Who a step runs for, when `connect()` runs it: their signal ends the step as a logout does. */
export interface StepCaller {
  readonly signal?: AbortSignal | undefined;
  /** Set once `allocateParty` was sent: from then on the party may exist, whatever ends the step. */
  allocationSent?: boolean;
}

export interface StepScope {
  readonly signal: AbortSignal;
  /** Awaits `promise`, ending the step as superseded as soon as its context ends. */
  guard<T>(promise: Promise<T>): Promise<T>;
  /** Throws {@link Superseded} when the context ended. */
  check(): void;
  /**
   * `check()`, then `value`: wrap every `await` of a helper (`scope.resumed(await helper(...))`). A helper's own
   * final check does not cover its caller, which resumes a microtask later: a wallet change or logout can land in
   * between, so the caller checks again before it writes state or calls anything that does.
   */
  resumed<T>(value: T): T;
  /**
   * Marks the step as having taken effect (published state the user sees). A step superseded afterwards, while its
   * wallet is still selected, keeps that state and reports `done`.
   */
  commit(): void;
  /** Tells the latch the step is about to hand something to the wallet or ledger to submit. */
  markSubmitted(): void;
}

export async function runStep<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  step: CantonPrivySessionStep,
  /** Resolves with a refusal when the step found it cannot go on (it took no action). */
  body: (scope: StepScope) => Promise<CantonPrivySessionRefusal | void>,
  caller?: StepCaller,
): Promise<CantonPrivySessionResult> {
  if (session.disposed) return refused("disposed");
  if (session.operation !== null) return refused("busy");
  const owner = session.walletScope;
  let result: CantonPrivySessionResult = FAILED;
  let ran = false;
  // A shared latch may hold the step back: whoever asked and left meanwhile is answered now, and it never starts.
  let abandoned = false;
  // The wallet scope current when the step took effect (a created wallet's own, after `createWallet`), or null.
  let committed: AbortController | null = null;
  let outcome: { readonly status: string; readonly reason?: string };
  let leave = () => {};
  const leaving = [owner.signal, ...(caller?.signal ? [caller.signal] : [])];
  try {
    const running = session.latch.run(
      session.latchLabel,
      async (latchContext) => {
        if (abandoned) return;
        ran = true;
        const controller = new AbortController();
        const abort = () => controller.abort();
        const sources = [owner.signal, latchContext.signal];
        if (caller?.signal) sources.push(caller.signal);
        for (const source of sources) {
          if (source.aborted) controller.abort();
          else source.addEventListener("abort", abort, { once: true });
        }
        const { signal } = controller;
        const check = () => {
          if (signal.aborted || session.disposed) throw new Superseded();
        };
        const scope: StepScope = {
          signal,
          check,
          resumed: (value) => {
            check();
            return value;
          },
          commit: () => {
            committed = session.walletScope;
          },
          markSubmitted: () => {
            latchContext.markSubmitted?.();
          },
          guard: (promise) =>
            new Promise((resolve, reject) => {
              const onAbort = () => reject(new Superseded());
              // The work is always observed, so its late rejection after an abort is never unhandled.
              promise.then(
                (value) => {
                  signal.removeEventListener("abort", onAbort);
                  if (signal.aborted) onAbort();
                  else resolve(value);
                },
                (caught: unknown) => {
                  signal.removeEventListener("abort", onAbort);
                  if (signal.aborted) onAbort();
                  else reject(caught);
                },
              );
              if (signal.aborted) onAbort();
              else signal.addEventListener("abort", onAbort, { once: true });
            }),
        };
        session.operation = step;
        // A step that starts again supersedes the earlier step failure (a failed build stays in `buildError`).
        session.error = null;
        publish(session);
        try {
          check();
          const refusal = await body(scope);
          result = refusal ? refused(refusal) : DONE;
        } catch (caught) {
          if (
            caught instanceof Superseded ||
            signal.aborted ||
            session.disposed
          ) {
            result = tookEffect() ? DONE : SUPERSEDED;
          } else {
            session.error = Object.freeze({ phase: step, error: caught });
            result = FAILED;
          }
        } finally {
          for (const source of sources) {
            source.removeEventListener("abort", abort);
          }
          session.operation = null;
        }
      },
    );
    const left = new Promise<{ readonly status: string }>((resolve) => {
      leave = () => {
        if (ran) return;
        abandoned = true;
        resolve({ status: "dropped" });
      };
      for (const signal of leaving) signal.addEventListener("abort", leave);
      if (leaving.some((signal) => signal.aborted)) leave();
    });
    outcome = await Promise.race([running, left]);
  } catch {
    outcome = { status: "failed" };
  } finally {
    for (const signal of leaving) signal.removeEventListener("abort", leave);
  }
  if (!ran) {
    if (session.disposed) return refused("disposed");
    if (abandoned) {
      if (forgetAbortedLoad()) sync(session);
      return SUPERSEDED;
    }
    if (outcome.status === "refused" && outcome.reason === "busy") {
      return refused("busy");
    }
    if (outcome.status === "refused" && outcome.reason === "disposed") {
      return refused("disposed");
    }
    return refused("latch-unavailable");
  }
  if (outcome.status !== "done" && outcome.status !== "failed") {
    // The latch abandoned the run (a context change): unless the step already took effect, it is not published.
    if (result === DONE && !tookEffect()) result = SUPERSEDED;
  }
  forgetAbortedLoad();
  sync(session);
  return result;

  /** Forgets the list an aborted `connect()` loaded before it used a party: a returning visit restores as if never asked. */
  function forgetAbortedLoad(): boolean {
    if (
      !caller?.signal?.aborted ||
      !session.discoveryLoader?.signal?.aborted ||
      owner.signal.aborted ||
      session.partyId !== null
    ) {
      return false;
    }
    session.discovery = null;
    session.discoveryLoader = null;
    session.restoreStarted = false;
    return true;
  }

  /** The step published state that is still current: its wallet is selected and the session is alive. */
  function tookEffect(): boolean {
    return committed !== null && !committed.signal.aborted && !session.disposed;
  }
}

export function stepPreconditions<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): CantonPrivySessionRefusal | null {
  if (session.disposed) return "disposed";
  if (session.operation !== null) return "busy";
  if (!authenticated(session)) return "logged-out";
  if (!selectedWallet(session) || !currentFingerprint(session))
    return "no-wallet";
  return null;
}

export async function listInto<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  wallet: TWallet,
  scope: StepScope,
): Promise<CantonPrivyPartyDiscovery> {
  const listed = await scope.guard(
    session.deps.listParties({
      wallet: sessionUserWallet(session, wallet),
      transport: session.input.transport({
        purpose: "list-parties",
        signal: scope.signal,
      }),
      ...(session.input.hintBase !== undefined
        ? { hintBase: session.input.hintBase }
        : {}),
      signal: scope.signal,
    }),
  );
  scope.check();
  return Object.freeze({ ...listed });
}

export async function onboardHint<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  wallet: TWallet,
  ctx: CantonPrivySessionContext,
  hint: string,
  scope: StepScope,
  caller?: StepCaller,
): Promise<CantonPrivyPartyResult> {
  // Creating allocates the party (topology the user signs).
  scope.markSubmitted();
  const transport = session.input.transport({
    purpose: "create-party",
    signal: scope.signal,
  });
  const result = await scope.guard(
    session.deps.onboard({
      wallet: sessionUserWallet(session, wallet),
      audience: ctx.audience,
      transport: {
        call: (op, account, params, options) => {
          if (op === "allocateParty" && caller) caller.allocationSent = true;
          return transport.call(op, account, params, options);
        },
      },
      partyHint: hint,
      ...(session.input.maxPreparedTtlMs !== undefined
        ? { maxPreparedTtlMs: session.input.maxPreparedTtlMs }
        : {}),
      signal: scope.signal,
    }),
  );
  scope.check();
  return result;
}

/**
 * Recovery or a choice: looks the party up and never approves, signs or allocates. `missing` only on the backend's
 * positive not-found answer; a failed lookup rejects.
 */
export async function lookUpHint<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  wallet: TWallet,
  hint: string,
  purpose: "recover-party" | "choose-party",
  scope: StepScope,
): Promise<CantonPrivyPartyLookup> {
  const found = await scope.guard(
    session.deps.findParty({
      publicKeyDer: privyCantonWalletPublicKeyDer(wallet),
      transport: session.input.transport({ purpose, signal: scope.signal }),
      partyHint: hint,
      signal: scope.signal,
    }),
  );
  scope.check();
  return found;
}

/**
 * A row's party from a lookup: the found party, else `missing-party`. Marks an unlisted row `missing` on a positive
 * not-found answer only, and clears the mark on a hit.
 */
export function resolveRow<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  row: Pick<CantonPrivySessionPartyChoice, "partyId" | "listed">,
  found: CantonPrivyPartyLookup,
): string | "missing-party" {
  if (found.status === "found") {
    if (
      session.missingPartyIds.has(row.partyId) ||
      session.missingPartyIds.has(found.partyId)
    ) {
      const next = new Set(session.missingPartyIds);
      next.delete(row.partyId);
      next.delete(found.partyId);
      session.missingPartyIds = next;
    }
    return found.partyId;
  }
  if (!row.listed && !session.missingPartyIds.has(row.partyId)) {
    session.missingPartyIds = new Set([
      ...session.missingPartyIds,
      row.partyId,
    ]);
  }
  return "missing-party";
}

/** Re-reads the policy after a choice, best effort, and says whether the stored party followed. */
export async function followPolicy<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  chosen: string,
  scope: StepScope,
): Promise<boolean | null> {
  let policy: CantonPrivyPartyPolicy | undefined;
  try {
    policy = await scope.guard(
      session.input.refreshPolicy
        ? session.input.refreshPolicy(scope.signal)
        : session.input
            .loadContext(scope.signal)
            .then((next) => next.partyPolicy),
    );
  } catch (caught) {
    if (caught instanceof Superseded) throw caught;
    return null;
  }
  scope.check();
  // A successful refresh replaces the cached policy, an absent one included; only a failed refresh keeps it.
  if (session.context) {
    const { partyPolicy: _previous, ...rest } = session.context;
    session.context = Object.freeze(
      policy ? { ...rest, partyPolicy: policy } : rest,
    );
  }
  const stored = policy?.storedPartyId;
  if (typeof stored !== "string" || stored === "") return null;
  return stored === chosen;
}

export function load<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  options: { readonly recoverPreferred?: boolean } = {},
  caller?: StepCaller,
): Promise<CantonPrivySessionResult> {
  const blocked = stepPreconditions(session);
  if (blocked) return Promise.resolve(refused(blocked));
  return runStep(
    session,
    "load",
    async (scope) => {
      const wallet = selectedWallet(session);
      const fingerprint = currentFingerprint(session);
      if (!wallet || !fingerprint) throw new Superseded();
      const loaded = await scope.guard(session.input.loadContext(scope.signal));
      scope.check();
      const ctx: CantonPrivySessionContext = Object.freeze({ ...loaded });
      const listed = scope.resumed(await listInto(session, wallet, scope));
      // The context and the list take effect together.
      session.context = ctx;
      // A list the page loaded stays the page's, whoever loads it again.
      if (session.discovery === null || session.discoveryLoader !== null)
        session.discoveryLoader = caller ?? null;
      session.discovery = listed;
      // Only a row the new list still leaves out can stay missing.
      session.missingPartyIds = keepUnlisted(
        session.missingPartyIds,
        listed.parties,
      );
      scope.commit();
      if (!options.recoverPreferred || session.partyId !== null) return;
      const remembered = scope.resumed(
        await rememberedHint(session, wallet.address),
      );
      const preferred = preferredCantonPrivyParty({
        parties: listed.parties,
        publicKeyFingerprint: fingerprint,
        rememberedHint: remembered,
        ...(ctx.partyPolicy ? { partyPolicy: ctx.partyPolicy } : {}),
      });
      if (!preferred) return;
      // A preferred party made elsewhere whose hint has surrounding whitespace is not restored: the SDK refuses such a hint
      // (as choose answers unsupported-hint), so the session stays at choose-party instead of failing the load.
      if (hasSurroundingWhitespace(preferred.partyHint)) return;
      // A miss (the stored party is gone) leaves the session at choose-party: creating one is the user's action.
      const listedPreferred = listed.parties.find(
        (party) => party.partyId === preferred.partyId,
      );
      const recovered = resolveRow(
        session,
        {
          partyId: preferred.partyId,
          listed: listedPreferred !== undefined,
        },
        scope.resumed(
          await lookUpHint(
            session,
            wallet,
            preferred.partyHint,
            "recover-party",
            scope,
          ),
        ),
      );
      // An unlisted row the backend positively lacks is now shown `missing`, so `create` may take its hint again.
      if (recovered === "missing-party") return;
      session.partyId = recovered;
      session.error = null;
    },
    caller,
  );
}

export function refreshParties<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
): Promise<CantonPrivySessionResult> {
  const blocked = stepPreconditions(session);
  if (blocked) return Promise.resolve(refused(blocked));
  if (session.context === null) return Promise.resolve(refused("not-loaded"));
  return runStep(session, "list-parties", async (scope) => {
    const wallet = selectedWallet(session);
    if (!wallet) throw new Superseded();
    session.discovery = scope.resumed(await listInto(session, wallet, scope));
    session.discoveryLoader = null;
    // Only a row the new list still leaves out can stay missing.
    session.missingPartyIds = keepUnlisted(
      session.missingPartyIds,
      session.discovery.parties,
    );
    scope.commit();
  });
}

export async function settleChoice<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  wallet: TWallet,
  hint: string,
  onboarded: Pick<CantonPrivyPartyResult, "partyId" | "recovered">,
  relist: boolean,
  scope: StepScope,
): Promise<void> {
  // Its caller resumed from an await: the step may have ended since.
  scope.check();
  // The party is in use from here on, whatever happens to the follow-ups below.
  session.partyId = onboarded.partyId;
  if (session.missingPartyIds.has(onboarded.partyId)) {
    const next = new Set(session.missingPartyIds);
    next.delete(onboarded.partyId);
    session.missingPartyIds = next;
  }
  session.error = null;
  const choice: CantonPrivySessionChoice = Object.freeze({
    partyId: onboarded.partyId,
    recovered: onboarded.recovered,
    policyFollowed: null,
  });
  session.lastChoice = choice;
  rememberHint(session, wallet.address, hint);
  scope.commit();
  // Tears down the old party's provider at once (no write may sign as it); the new one builds after the step.
  sync(session);
  if (relist) {
    // The new party joins the list, and the next suggestion moves on. Best effort.
    try {
      session.discovery = scope.resumed(await listInto(session, wallet, scope));
      // Only a row the new list still leaves out can stay missing.
      session.missingPartyIds = keepUnlisted(
        session.missingPartyIds,
        session.discovery.parties,
      );
    } catch (caught) {
      if (caught instanceof Superseded) throw caught;
    }
  }
  const policyFollowed = scope.resumed(
    await followPolicy(session, onboarded.partyId, scope),
  );
  if (policyFollowed !== null) {
    session.lastChoice = Object.freeze({ ...choice, policyFollowed });
  }
}

export function choose<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  hint: string,
  caller?: StepCaller,
): Promise<CantonPrivySessionResult> {
  const blocked = stepPreconditions(session);
  if (blocked) return Promise.resolve(refused(blocked));
  const rows = choices(session);
  if (session.context === null || rows === null) {
    return Promise.resolve(refused("not-loaded"));
  }
  // The listed hint exactly: a hint is never trimmed.
  const row = rows.find((candidate) => candidate.partyHint === hint);
  if (!row) return Promise.resolve(refused("unknown-party"));
  // A party made elsewhere with surrounding whitespace in its hint: listed, but the SDK refuses such a hint (onboarding
  // and the backend's lookup would), so choosing it is refused here rather than thrown later.
  if (hasSurroundingWhitespace(row.partyHint)) {
    return Promise.resolve(refused("unsupported-hint"));
  }
  // A `missing` row is looked up again, not refused up front: the party may have appeared since.
  return runStep(
    session,
    "choose-party",
    async (scope) => {
      const wallet = selectedWallet(session);
      if (!wallet || !session.context) throw new Superseded();
      // A choice only binds an existing party: it never approves, signs or allocates (creating is `create`).
      const resolved = resolveRow(
        session,
        row,
        scope.resumed(
          await lookUpHint(session, wallet, hint, "choose-party", scope),
        ),
      );
      if (resolved === "missing-party") return resolved;
      await settleChoice(
        session,
        wallet,
        hint,
        { partyId: resolved, recovered: true },
        false,
        scope,
      );
    },
    caller,
  );
}

export function createBlocker<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  hint: string,
): CantonPrivyPartyHintError | "policy" | null {
  const policy = session.context?.partyPolicy;
  const blocker = cantonPrivyCreatePartyBlocker({
    hint: typeof hint === "string" ? hint : "",
    // A missing row's hint is free to create again (only an unlisted row is ever missing: a listed one is taken).
    choices:
      choices(session)?.filter((choice) => !choice.missing) ??
      session.discovery?.parties ??
      [],
    ...(policy ? { partyPolicy: policy } : {}),
  });
  // A missing row names a party that has its hint already, which the rule for new hints may not allow.
  return blocker !== "policy" &&
    choices(session)?.some((row) => row.missing && row.partyHint === hint)
    ? null
    : blocker;
}

export function create<TWallet extends PrivyCantonBrowserWallet>(
  session: SessionContext<TWallet>,
  hint: string,
  caller?: StepCaller,
): Promise<CantonPrivySessionResult> {
  const blocked = stepPreconditions(session);
  if (blocked) return Promise.resolve(refused(blocked));
  if (session.context === null || session.discovery === null) {
    return Promise.resolve(refused("not-loaded"));
  }
  const blocker = createBlocker(session, hint);
  if (blocker !== null) return Promise.resolve(refused(blocker));
  // createBlocker refused a hint with surrounding whitespace: the hint is used exactly as given.
  const partyHint = hint;
  return runStep(
    session,
    "create-party",
    async (scope) => {
      const wallet = selectedWallet(session);
      const ctx = session.context;
      if (!wallet || !ctx) throw new Superseded();
      const onboarded = scope.resumed(
        await onboardHint(session, wallet, ctx, partyHint, scope, caller),
      );
      await settleChoice(session, wallet, partyHint, onboarded, true, scope);
    },
    caller,
  );
}
