// Copyright (c) 2025-2026 Digital Asset (Switzerland) GmbH and/or its affiliates. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

import {
    isRpcError,
    PartyMode,
    SigningProvider,
} from '@canton-network/core-signing-lib'
import type { PrivyNodeClient } from '@fairmint/canton-privy-sdk/privy-node'
import { beforeAll, describe, expect, test, vi } from 'vitest'

import PrivySigningDriver, {
    type PrivyConfig,
    type PrivyHashingSchemeVersion,
} from './index.ts'

const PARTICIPANT_ID = `participant1::1220${'ab'.repeat(32)}`

let authorizationKey: string

beforeAll(async () => {
    const pair = await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['sign', 'verify']
    )
    const pkcs8 = await crypto.subtle.exportKey('pkcs8', pair.privateKey)
    authorizationKey = Buffer.from(pkcs8).toString('base64')
})

function config(overrides: Partial<PrivyConfig> = {}): PrivyConfig {
    return {
        appId: 'app-id',
        appSecret: 'app-secret',
        authorizationKey,
        participantId: PARTICIPANT_ID,
        privyPolicyIds: ['policy-1'],
        ...overrides,
    }
}

/** A Privy client whose wallet listing answers `list`; nothing else is reachable */
function fakeClient(list: () => Promise<unknown>) {
    const listMock = vi.fn(list)
    const unreachable = () => {
        throw new Error('not reachable in this test')
    }
    const client = {
        wallets: () => ({ list: listMock }),
        keyQuorums: unreachable,
        intents: unreachable,
    } as unknown as PrivyNodeClient
    return { client, listMock }
}

describe('PrivySigningDriver', () => {
    test('is an external-party driver registered as privy, keyed by the user', () => {
        const driver = new PrivySigningDriver(config())

        expect(driver.partyMode).toBe(PartyMode.EXTERNAL)
        expect(driver.signingProvider).toBe(SigningProvider.PRIVY)
        expect(driver.label).toBe('Privy')
        expect(driver.requiredClaims).toEqual(['sub'])
    })

    test.each([
        ['appId', { appId: '' }],
        ['appSecret', { appSecret: ' ' }],
        ['authorizationKey', { authorizationKey: '' }],
        ['participantId', { participantId: '' }],
        ['privyPolicyIds', { privyPolicyIds: [] }],
    ])('refuses a config without %s', (name, overrides) => {
        expect(() => new PrivySigningDriver(config(overrides))).toThrow(name)
    })

    test.each([
        ['participantId', { participantId: 'participant1::1220abcd' }],
        ['authorization key', { authorizationKey: 'not-a-key' }],
        [
            'hashingSchemeVersion',
            {
                hashingSchemeVersion:
                    'HASHING_SCHEME_VERSION_V4' as PrivyHashingSchemeVersion,
            },
        ],
    ])('refuses a malformed %s when built', (name, overrides) => {
        expect(() => new PrivySigningDriver(config(overrides))).toThrow(name)
    })

    test('keeps one controller per user', () => {
        const driver = new PrivySigningDriver(config())

        const alice = driver.controller({ sub: 'alice' })

        expect(driver.controller({ sub: 'alice' })).toBe(alice)
        expect(driver.controller({ sub: 'bob' })).not.toBe(alice)
    })

    test('evicts the least recently used user, not the first one seen', () => {
        const driver = new PrivySigningDriver(config())
        const first = driver.controller({ sub: 'user-0' })
        const second = driver.controller({ sub: 'user-1' })
        for (let i = 2; i < 1_000; i += 1) {
            driver.controller({ sub: `user-${i}` })
        }

        expect(driver.controller({ sub: 'user-0' })).toBe(first)
        driver.controller({ sub: 'user-1000' })

        expect(driver.controller({ sub: 'user-0' })).toBe(first)
        expect(driver.controller({ sub: 'user-1' })).not.toBe(second)
    })

    test('answers an empty user ID with an RPC error, not a throw', async () => {
        const { client, listMock } = fakeClient(async () => ({ data: [] }))
        const controller = new PrivySigningDriver(config(), {
            client,
        }).controller({ sub: ' ' })

        expect(isRpcError(await controller.getKeys())).toBe(true)
        expect(
            await controller.subscribeTransactions({ txIds: ['tx-1'] })
        ).toEqual(expect.objectContaining({ txId: 'tx-1', status: 'failed' }))
        expect(listMock).not.toHaveBeenCalled()
    })

    test('serves a subject of any length', async () => {
        const { client } = fakeClient(async () => ({
            data: [],
            next_cursor: null,
        }))
        const controller = new PrivySigningDriver(config(), {
            client,
        }).controller({ sub: 'x'.repeat(4_096) })

        expect(await controller.getKeys()).toEqual({ keys: [] })
    })

    test('refuses every message without calling Privy', async () => {
        const { client, listMock } = fakeClient(async () => ({ data: [] }))
        const controller = new PrivySigningDriver(config(), {
            client,
        }).controller({ sub: 'alice' })

        const result = await controller.signMessage({
            message: 'hello',
            keyIdentifier: { id: 'wallet-1' },
        })

        expect(result).toEqual(
            expect.objectContaining({ error: 'MANAGED_POLICY_DENIED' })
        )
        expect(listMock).not.toHaveBeenCalled()
    })

    test('reports its configuration without the secrets, and takes none at runtime', async () => {
        const controller = new PrivySigningDriver(config()).controller({
            sub: 'alice',
        })
        const expected = {
            signingProvider: 'privy',
            partyMode: 'external',
            participantId: PARTICIPANT_ID,
            policyId: 'wallet-gateway',
        }

        expect(await controller.getConfiguration()).toEqual(expected)
        expect(
            await controller.setConfiguration({ appSecret: 'other' })
        ).toEqual(expected)
    })

    test('lists the keys the authorization key owns on the canton chain', async () => {
        const { client, listMock } = fakeClient(async () => ({
            data: [],
            next_cursor: null,
        }))
        const controller = new PrivySigningDriver(config(), {
            client,
        }).controller({ sub: 'alice' })

        expect(await controller.getKeys()).toEqual({ keys: [] })
        expect(listMock).toHaveBeenCalledWith(
            expect.objectContaining({ chain_type: 'canton' })
        )
    })

    test('answers a Privy failure as an RPC error without its message', async () => {
        const { client } = fakeClient(async () => {
            throw new Error('response body with app-secret')
        })
        const controller = new PrivySigningDriver(config(), {
            client,
        }).controller({ sub: 'alice' })

        const result = await controller.getKeys()

        expect(isRpcError(result)).toBe(true)
        expect(JSON.stringify(result)).not.toContain('app-secret')
    })

    test('refuses a malformed key identifier without calling Privy', async () => {
        const { client, listMock } = fakeClient(async () => ({ data: [] }))
        const controller = new PrivySigningDriver(config(), {
            client,
        }).controller({ sub: 'alice' })

        const result = await controller.signTransaction({
            tx: 'not a transaction',
            txHash: 'not a hash',
            keyIdentifier: { publicKey: 'not a key' },
        })

        expect(result).toEqual(
            expect.objectContaining({ error: 'INVALID_SIGNING_REQUEST' })
        )
        expect(listMock).not.toHaveBeenCalled()
    })
})
