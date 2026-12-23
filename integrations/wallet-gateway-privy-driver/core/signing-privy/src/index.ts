// Copyright (c) 2025-2026 Digital Asset (Switzerland) GmbH and/or its affiliates. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

import { createHash } from 'node:crypto'

import {
    buildController,
    type ClaimsFor,
    type Methods,
    PartyMode,
    type SigningDriverInterface,
    SigningProvider,
} from '@canton-network/core-signing-lib'
import {
    privySigningDriverMethods,
    type PrivyNodeClient,
    type PrivySigningDriverMethods,
    type PrivySigningDriverPolicy,
} from '@fairmint/canton-privy-sdk/privy-node'
import { PrivyClient } from '@privy-io/node'

export type PrivyHashingSchemeVersion =
    | 'HASHING_SCHEME_VERSION_V2'
    | 'HASHING_SCHEME_VERSION_V3'

export interface PrivyConfig {
    /** Privy app ID */
    appId: string
    /** Privy app secret */
    appSecret: string
    /**
     * The Wallet Gateway's Privy authorization private key: base64 PKCS#8
     * P-256, as the Privy dashboard gives it. It owns every key the driver
     * creates.
     */
    authorizationKey: string
    /**
     * The participant that hosts the Wallet Gateway's parties
     * (`name::1220…`). The driver signs a party's topology only for this
     * participant.
     */
    participantId: string
    /** The Privy policy IDs every key gets, and every key must carry */
    privyPolicyIds: string[]
    /**
     * The only hashing scheme the driver signs transactions under. It must
     * match the Wallet Gateway's `hashingScheme.version`. Defaults to V3:
     * a V2 transaction has no ledger-enforced expiry.
     */
    hashingSchemeVersion?: PrivyHashingSchemeVersion
}

export interface PrivyDriverOptions {
    /** Replaces the `PrivyClient` built from `appId` and `appSecret` */
    client?: PrivyNodeClient
    now?: () => number
}

/**
 * Users whose controllers are kept, least recently used evicted first. An
 * evicted user's signed-transaction history is lost. Each controller keeps
 * at most 1,000 signed transactions.
 */
const MAX_CACHED_USERS = 1_000

const HASHING_SCHEMES: readonly PrivyHashingSchemeVersion[] = [
    'HASHING_SCHEME_VERSION_V2',
    'HASHING_SCHEME_VERSION_V3',
]

function required(value: string | undefined, name: string): string {
    if (typeof value !== 'string' || !value.trim()) {
        throw new Error(`Privy signing driver: ${name} is required`)
    }
    return value
}

/**
 * The SDK user ID of a Wallet Gateway subject: a fixed prefix and the SHA-256
 * of the exact `sub`. The Gateway's `sub` comes from any identity provider,
 * and the SDK canonicalizes a Privy user ID (`did:privy:alice` and `alice`
 * are one Privy user), so the raw `sub` would give two subjects one set of
 * keys. The hash keeps every distinct `sub` apart, bounds the ID's length and
 * never starts with `did:privy:`.
 */
function gatewayUserId(sub: string): string {
    const digest = createHash('sha256').update(sub, 'utf8').digest('hex')
    return `wallet-gateway-sub:${digest}`
}

function refusal(error: string, description: string) {
    return { error, error_description: description }
}

/**
 * The policy the driver asks before each signature. The Wallet Gateway user
 * approves every transaction in the Wallet Gateway, so it allows each
 * transaction and party topology the driver could decode and bind to the
 * user's key. It allows no message.
 */
function gatewayApprovalPolicy(
    privyPolicyIds: [string, ...string[]]
): PrivySigningDriverPolicy {
    return {
        id: 'wallet-gateway',
        privyPolicyIds,
        authorize: async () => ({
            allow: true,
            decisionId: crypto.randomUUID(),
        }),
    }
}

/** A controller for a `sub` the driver cannot serve: every call is refused. */
function refusingController(): Methods {
    const refused = async () =>
        refusal(
            'INVALID_SIGNING_REQUEST',
            "The Wallet Gateway user's ID is not valid for the Privy driver."
        )
    return buildController({
        signTransaction: refused,
        signMessage: refused,
        getTransaction: refused,
        getTransactions: refused,
        getKeys: refused,
        createKey: refused,
        getConfiguration: refused,
        setConfiguration: refused,
        subscribeTransactions: async ({ txIds }) => ({
            txId: txIds[0] ?? '',
            status: 'failed',
            failureReason: 'INVALID_SIGNING_REQUEST',
        }),
    })
}

export default class PrivySigningDriver implements SigningDriverInterface<'sub'> {
    public partyMode = PartyMode.EXTERNAL
    public signingProvider = SigningProvider.PRIVY
    public label = 'Privy'
    public requiredClaims = ['sub'] as const

    private readonly client: PrivyNodeClient
    private readonly authorizationKey: string
    private readonly participantId: string
    private readonly hashingSchemeVersion: PrivyHashingSchemeVersion
    private readonly policy: PrivySigningDriverPolicy
    private readonly now: (() => number) | undefined
    // The driver remembers a key's signed transactions per user, for
    // getTransaction: one controller per user (keyed by the exact `sub`),
    // not one per request
    private readonly controllers = new Map<string, Methods>()

    constructor(config: PrivyConfig, options: PrivyDriverOptions = {}) {
        this.authorizationKey = required(
            config.authorizationKey,
            'authorizationKey'
        )
        this.participantId = required(config.participantId, 'participantId')
        const [first, ...rest] = config.privyPolicyIds ?? []
        if (first === undefined) {
            throw new Error(
                'Privy signing driver: privyPolicyIds needs at least one Privy policy ID'
            )
        }
        this.policy = gatewayApprovalPolicy([first, ...rest])
        const scheme =
            config.hashingSchemeVersion ?? 'HASHING_SCHEME_VERSION_V3'
        if (!HASHING_SCHEMES.includes(scheme)) {
            throw new Error(
                'Privy signing driver: hashingSchemeVersion must be HASHING_SCHEME_VERSION_V2 or HASHING_SCHEME_VERSION_V3'
            )
        }
        this.hashingSchemeVersion = scheme
        this.client =
            options.client ??
            new PrivyClient({
                appId: required(config.appId, 'appId'),
                appSecret: required(config.appSecret, 'appSecret'),
            })
        this.now = options.now
        // The SDK checks the participant ID and the authorization key when a
        // user's methods are built. Build one now so a bad config fails at
        // registration, not on every user's first call.
        try {
            this.methodsFor('configuration-check')
        } catch (error) {
            throw new Error(
                `Privy signing driver: ${error instanceof Error ? error.message : 'invalid configuration'}`,
                { cause: error }
            )
        }
    }

    private methodsFor(sub: string): PrivySigningDriverMethods {
        if (!sub.trim()) {
            throw new Error('The Wallet Gateway user has no sub')
        }
        return privySigningDriverMethods({
            client: this.client,
            authorizationKey: this.authorizationKey,
            policy: this.policy,
            participantId: this.participantId,
            userId: gatewayUserId(sub),
            ...(this.now && { now: this.now }),
        })
    }

    public controller = ({ sub }: ClaimsFor<'sub'>): Methods => {
        const known = this.controllers.get(sub)
        if (known) {
            // Least recently used goes first: a hit moves the user to the end
            this.controllers.delete(sub)
            this.controllers.set(sub, known)
            return known
        }
        let methods: PrivySigningDriverMethods
        try {
            methods = this.methodsFor(sub)
        } catch {
            return refusingController()
        }
        const hashingSchemeVersion = this.hashingSchemeVersion
        const controller = buildController({
            ...methods,
            // Pinned, so a transaction under another scheme (V2 when the
            // Gateway prepares V3) is refused as a hash mismatch
            signTransaction: (params) =>
                methods.signTransaction(
                    params.extraParams?.txPurpose === 'topology'
                        ? params
                        : {
                              ...params,
                              extraParams: {
                                  ...params.extraParams,
                                  hashingSchemeVersion,
                              },
                          }
                ),
            // Refused here, before Privy is called, whatever the SDK's
            // policy defaults become
            signMessage: async () =>
                refusal(
                    'MANAGED_POLICY_DENIED',
                    'The Privy signing driver signs no messages.'
                ),
        })
        if (this.controllers.size >= MAX_CACHED_USERS) {
            const [oldest] = this.controllers.keys()
            if (oldest !== undefined) {
                this.controllers.delete(oldest)
            }
        }
        this.controllers.set(sub, controller)
        return controller
    }
}
