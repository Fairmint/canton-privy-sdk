#!/usr/bin/env python3
"""A canton-privy-rpc v1 conformance server, Python standard library only, written from docs/wire-spec.md. It computes
the configuration, envelope checks, binding tokens, expiry, clock skew, signatures, claim-once replay and, with
--onboarding, the party topology's decoding, checks and multi-hash; it fakes the participant
(docs/vectors/ledger-fixtures) and a prepared transaction's hash (a lookup in docs/vectors/prepared-transactions.json)."""
import argparse, base64, hashlib, hmac, json, re, threading, time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# Ed25519 verification (RFC 8032)
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)

def _x(y, sign):
    xx = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P: x = x * SQRT_M1 % P
    if (x * x - xx) % P or (x == 0 and sign): return None
    return P - x if x & 1 != sign else x

def _decode(s):
    y = int.from_bytes(s, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _x(y, sign) if y < P else None
    return None if x is None else (x, y, 1, x * y % P)

def _add(a, b):
    A, B = (a[1] - a[0]) * (b[1] - b[0]) % P, (a[1] + a[0]) * (b[1] + b[0]) % P
    C, E = 2 * a[3] * b[3] * D % P, 2 * a[2] * b[2] % P
    e, f, g, h = B - A, E - C, E + C, B + A
    return (e * f % P, g * h % P, f * g % P, e * h % P)

def _mul(n, pt):
    q = (0, 1, 1, 0)
    while n:
        if n & 1: q = _add(q, pt)
        pt, n = _add(pt, pt), n >> 1
    return q

def _same(a, b):  # projective equality
    return (a[0] * b[2] - b[0] * a[2]) % P == 0 and (a[1] * b[2] - b[1] * a[2]) % P == 0
BASE = _decode((4 * pow(5, P - 2, P) % P).to_bytes(32, "little"))
IDENTITY = (0, 1, 1, 0)

def ed25519_verify(public, message, signature):
    a, r = _decode(public), _decode(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= L or len(signature) != 64: return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % L
    return _same(_mul(s, BASE), _add(r, _mul(k, a)))

DER_PREFIX = bytes.fromhex("302a300506032b6570032100")
CANTON_HASH = re.compile(r"^1220[0-9a-f]{64}$")
COMMAND_ID = re.compile(r"^[A-Za-z0-9._:\-#/ ]{1,255}$")
COMMAND_KINDS = {"CreateCommand", "ExerciseCommand", "CreateAndExerciseCommand", "ExerciseByKeyCommand"}
B64 = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")

def b64url(data): return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
def b64decode(text):
    if not isinstance(text, str) or not B64.match(text.strip()): raise ValueError("not base64")
    t = text.strip().replace("-", "+").replace("_", "/").rstrip("=")
    return base64.b64decode(t + "=" * (-len(t) % 4))

def raw_key(public_key_der):
    """The 32-byte key of a raw or DER base64 key, refusing an invalid or small-order point."""
    data = b64decode(public_key_der)
    key = data[12:] if len(data) == 44 and data[:12] == DER_PREFIX else data if len(data) == 32 else None
    point = key and _decode(key)
    if not point or _same(_mul(8, point), IDENTITY): raise ValueError("invalid key")
    return key

def canton_hash(purpose, data): return b"\x12\x20" + hashlib.sha256(purpose.to_bytes(4, "big") + data).digest()
def fingerprint(key): return canton_hash(12, key).hex()
def namespace(party_id):
    parts = party_id.split("::") if isinstance(party_id, str) else []
    return parts[1] if len(parts) == 2 and parts[0] and CANTON_HASH.match(parts[1]) else None

def stable_id(prefix, parts):
    digest = hashlib.sha256()
    for part in parts:
        data = part.encode()
        digest.update(len(data).to_bytes(4, "big") + data)
    return prefix + "_" + b64url(digest.digest())

def iso(ms): return datetime.fromtimestamp(ms // 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"
def ms_of(text): return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() * 1000)
def bounded(value, limit=512): return isinstance(value, str) and 0 < len(value) <= limit and value == value.strip() and "\r" not in value and "\n" not in value

# "Party topology checks" of the wire specification
VARINT, TEXT, BYTES, PACKED = "varint", "text", "bytes", "packed"
SIGNING_KEY = {2: ("format", VARINT), 3: ("public_key", BYTES), 5: ("usage", PACKED), 6: ("key_spec", VARINT)}
SIGNING_KEYS = {1: ("keys", [SIGNING_KEY]), 2: ("threshold", VARINT)}
HOST_30 = {1: ("participant_uid", TEXT), 2: ("permission", VARINT)}
HOST_31 = {**HOST_30, 3: ("state", VARINT)}
PARTY_TO_PARTICIPANT = {
    30: {1: ("party", TEXT), 2: ("threshold", VARINT), 3: ("participants", [HOST_30]), 6: ("party_signing_keys", SIGNING_KEYS)},
    31: {1: ("party", TEXT), 2: ("threshold", VARINT), 3: ("participants", [HOST_31]), 4: ("party_signing_keys", SIGNING_KEYS)},
}
WRAPPER = {1: ("data", BYTES), 2: ("version", VARINT)}

class Undecodable(ValueError): pass

def read_varint(data, at):
    value = 0
    for index in range(5):
        if at >= len(data): raise Undecodable("truncated varint")
        byte, at = data[at], at + 1
        value |= (byte & 0x7F) << (7 * index)
        if byte < 0x80:
            if index and byte == 0: raise Undecodable("a varint longer than it must be")
            if value > 2**31 - 1: raise Undecodable("a varint out of range")
            return value, at
    raise Undecodable("a varint over 5 bytes")

def read_packed(data):
    values, at = [], 0
    while at < len(data):
        value, at = read_varint(data, at)
        values.append(value)
    return values

def read_message(data, fields):
    """One protobuf message as a dict, strictly. `fields` maps a number to (name, kind); a kind that is a dict is a message,
    one in a list a repeated message."""
    out = {name: [] if kind == PACKED or isinstance(kind, list) else 0 if kind == VARINT else "" if kind == TEXT else b"" if kind == BYTES else None
           for name, kind in fields.values()}
    at = last = 0
    while at < len(data):
        tag, at = read_varint(data, at)
        number, wire = tag >> 3, tag & 7
        if number not in fields: raise Undecodable(f"unexpected field {number}")
        name, kind = fields[number]
        if wire != (0 if kind == VARINT else 2): raise Undecodable(f"{name} has another wire type")
        if number < last or (number == last and not isinstance(kind, list)): raise Undecodable(f"{name} is out of order or repeated")
        last = number
        value, at = read_varint(data, at)  # the value, or its length
        if kind == VARINT:
            if value == 0: raise Undecodable(f"{name} holds its default")
            out[name] = value
            continue
        if value > len(data) - at: raise Undecodable(f"{name} is truncated")
        content, at = data[at:at + value], at + value
        if isinstance(kind, dict): out[name] = read_message(content, kind)
        elif isinstance(kind, list): out[name].append(read_message(content, kind[0]))
        else:
            if not content: raise Undecodable(f"{name} holds its default")
            if kind == TEXT and not all(0x20 <= byte <= 0x7E for byte in content): raise Undecodable(f"{name} is not printable ASCII")
            out[name] = content.decode("ascii") if kind == TEXT else read_packed(content) if kind == PACKED else content
    return out

def strict_base64(text):
    try:
        data = base64.b64decode(text, validate=True)
    except ValueError: raise Undecodable("not base64")
    if not data or base64.b64encode(data).decode() != text: raise Undecodable("not canonical base64")
    return data

def decode_topology(data):
    """An UntypedVersionedMessage around a TopologyTransaction that holds a PartyToParticipant."""
    wrapper = read_message(data, WRAPPER)
    if wrapper["version"] not in PARTY_TO_PARTICIPANT: raise Undecodable("another version than 30 or 31")
    mapping = {9: ("party_to_participant", PARTY_TO_PARTICIPANT[wrapper["version"]])}
    transaction = read_message(wrapper["data"], {1: ("operation", VARINT), 2: ("serial", VARINT), 3: ("mapping", mapping)})
    if not transaction["mapping"] or transaction["mapping"]["party_to_participant"] is None: raise Undecodable("no PartyToParticipant")
    return {"version": wrapper["version"], "operation": transaction["operation"], "serial": transaction["serial"], **transaction["mapping"]["party_to_participant"]}

def topology_multi_hash(transactions):
    hashes = sorted({canton_hash(11, data) for data in transactions})  # bytes sort as their lowercase hex does
    return canton_hash(55, len(hashes).to_bytes(4, "big") + b"".join(len(h).to_bytes(4, "big") + h for h in hashes))

def check_topology(transactions, multi_hash, party, key, participant_uid):
    """The recomputed multi-hash of a topology that creates `party` on this one participant with `key` alone, or a ValueError."""
    if not isinstance(transactions, list) or len(transactions) != 1: raise ValueError("not exactly one transaction")
    if not isinstance(transactions[0], str) or len(transactions[0]) > 4096: raise ValueError("not a transaction of at most 4096 characters")
    data = strict_base64(transactions[0])
    found = decode_topology(data)
    host = {"participant_uid": participant_uid, "permission": 2, **({"state": 4} if found["version"] == 31 else {})}
    keys = found["party_signing_keys"]
    if (found["operation"], found["serial"], found["party"], found["threshold"]) != (1, 1, party, 1): raise ValueError("another operation, party or threshold")
    if found["participants"] != [host]: raise ValueError("another hosting")
    if not keys or keys["threshold"] != 1 or len(keys["keys"]) != 1: raise ValueError("not exactly one key")
    if {**keys["keys"][0], "usage": sorted(keys["keys"][0]["usage"])} != {"format": 4, "public_key": DER_PREFIX + key, "usage": [1, 4, 5], "key_spec": 1}:
        raise ValueError("another key")
    if topology_multi_hash([data]) != multi_hash: raise ValueError("another multi-hash")
    return multi_hash.hex()

class LedgerError(Exception):
    """The participant's refusal; code None when its answer was lost."""
    def __init__(self, code=None):
        super().__init__(code)
        self.code = code

class FakeParticipant:
    """The four party calls of the Ledger JSON API, answered from docs/vectors/ledger-fixtures/parties.json."""
    def __init__(self, fixtures):
        self.uid, self.topologies, self.lock = fixtures["participantId"], fixtures["generateTopology"], threading.Lock()
        self.store = {entry["party"]: entry["isLocal"] for entry in fixtures["partyStore"]}

    def generate_topology(self, party_hint):
        if party_hint not in self.topologies: raise LedgerError("INVALID_ARGUMENT")
        return self.topologies[party_hint]["answer"]

    def allocate(self, transactions, signature, signed_by):  # a real participant verifies the signature
        case = next((c for c in self.topologies.values() if c["answer"]["topologyTransactions"] == transactions), None)
        with self.lock:
            if case is None or case["answer"]["partyId"] in self.store: raise LedgerError("INVALID_ARGUMENT")
            self.store[case["answer"]["partyId"]] = True
        if case.get("allocate") == "answer-lost": raise LedgerError()
        return case["answer"]["partyId"]

HTTP = {4100: 401, -32700: 400, -32600: 400, -32601: 404, -32602: 400, -32000: 400, -32005: 429}

class Refusal(Exception):
    def __init__(self, code, message, status=None, **data):
        super().__init__(message)
        self.code, self.message, self.data = code, message, data
        self.status = status or HTTP.get(code, 500)

def refuse(code, message, status=None, **data):
    """A refusal before the ledger was handed anything: submitted false (never with -32002)."""
    return Refusal(code, message, status, **data) if code == -32002 else Refusal(code, message, status, submitted=False, **data)

class Backend:
    def __init__(self, vectors, onboarding=False):
        load = lambda name: json.loads((vectors / name).read_text())
        self.config = load("conformance.json")
        self.ledger = load("ledger-fixtures/conformance.json")
        self.table = {t["preparedTransaction"]: t for t in load("prepared-transactions.json")["transactions"]}
        self.participant = FakeParticipant(load("ledger-fixtures/parties.json")) if onboarding else None
        self.secret = self.config["secretUtf8"].encode()
        self.started = time.time()
        self.claims, self.lock = set(), threading.Lock()  # the replay store; now(): the epoch at start, then real time

    def now(self): return ms_of(self.ledger["epoch"]) + int((time.time() - self.started) * 1000)

    def account(self, value):
        if not isinstance(value, dict) or set(value) != {"partyId", "publicKeyDer"} or not all(bounded(v) for v in value.values()):
            raise refuse(4100, "The account is invalid.")
        try:
            key = raw_key(value["publicKeyDer"])
        except ValueError: raise refuse(4100, "The account key is invalid.")
        if namespace(value["partyId"]) != fingerprint(key): raise refuse(4100, "The account's party namespace is not its key's fingerprint.")
        return value["partyId"], key

    def prepare(self, party, key, params):
        if isinstance(params, dict) and "command" in params and "commands" not in params:
            raise refuse(-32602, "prepare takes commands (a list) instead of command since 0.2.0: load the page again so its SDK matches the backend's.")
        allowed = {"commandId", "commands", "disclosedContracts", "synchronizerId", "packageIdSelectionPreference", "organization"}
        if not isinstance(params, dict) or not set(params) <= allowed:
            raise refuse(-32602, "prepare takes { commandId, commands, disclosedContracts?, synchronizerId?, packageIdSelectionPreference?, organization? }.")
        command_id, commands = params.get("commandId"), params.get("commands")
        if not isinstance(command_id, str) or not COMMAND_ID.match(command_id) or command_id != command_id.strip():
            raise refuse(-32602, "commandId is invalid.")
        if (not isinstance(commands, list) or not 1 <= len(commands) <= 32
                or not all(isinstance(c, dict) and len(c) == 1 and set(c) <= COMMAND_KINDS and isinstance(next(iter(c.values())), dict) for c in commands)):
            raise refuse(-32602, "commands must hold 1 to 32 Ledger API commands, each exactly one command.")
        if "organization" in params: raise refuse(-32602, "Organization approval is not offered.")
        synchronizer = params.get("synchronizerId", self.config["synchronizerId"])
        started = self.now()
        answer = self.ledger["prepare"].get(command_id)  # the participant, faked
        if answer is None:
            raise refuse(-32602, "The ledger could not prepare the command. The ledger found the command invalid.", category="invalid-command")
        checked = self.now()
        entry = self.table.get(answer["preparedTransaction"])  # a real backend recomputes the hash here
        if entry is None or entry["hashHex"] != answer["preparedTransactionHashHex"].lower() or answer["hashingSchemeVersion"] != "HASHING_SCHEME_VERSION_V2":
            raise refuse(-32603, "The prepared transaction hash could not be verified against the transaction; nothing was signed.", category="integrity")
        meta, skew = entry["metadata"], 5 * 60_000
        if (meta["actAs"] != [party] or meta["commandId"] != command_id or meta["synchronizerId"] != synchronizer
                or not (started - skew) * 1000 <= int(meta["preparationTimeMicros"]) <= (checked + skew) * 1000):
            raise refuse(-32603, "The prepared transaction is not the requested command's; nothing was signed.", category="integrity")
        state = {"preparedTransaction": answer["preparedTransaction"], "commandId": command_id}
        context = {"commandId": command_id, "hashingSchemeVersion": "HASHING_SCHEME_VERSION_V2"}
        return self.issue(party, key, "interactive-submission", command_id, synchronizer, entry["hashHex"], context, state, started)

    def issue(self, party, key, purpose, request_id, synchronizer, payload_hex, context, state, started):
        issued = self.now()
        expires = min(issued + self.config["ttlMs"], started + self.config["ttlMs"])
        if expires - issued < 1000: raise refuse(-32603, "Preparing the transaction used up its lifetime; nothing was signed.")
        operation = {
            "protocol": "canton-privy-rpc", "version": 1, "audience": self.config["audience"],
            "operationId": stable_id("op", [self.config["audience"], purpose, party, payload_hex]),
            "requestId": request_id, "purpose": purpose, "partyId": party,
            "publicKeyDer": base64.b64encode(DER_PREFIX + key).decode(), "publicKeyFingerprint": fingerprint(key),
            "synchronizerId": synchronizer, "payloadHex": payload_hex,
            "payloadBase64": base64.b64encode(bytes.fromhex(payload_hex)).decode(),
            "issuedAt": iso(issued), "expiresAt": iso(expires), "context": context,
        }
        body = b64url(json.dumps({"operation": operation, "state": state}, separators=(",", ":")).encode())
        mac = b64url(hmac.new(self.secret, f"cpb1.{body}".encode(), hashlib.sha256).digest())
        return {**operation, "bindingToken": f"cpb1.{body}.{mac}"}

    def verify(self, party, key, params, purpose):
        """A signed submission's operation and state: every check of "Binding token" up to the account's (steps 1 to 7)."""
        fields = {"operationId", "requestId", "bindingToken", "publicKeyDer", "signatureBase64"}
        if not isinstance(params, dict) or set(params) != fields or not all(isinstance(params[f], str) and 0 < len(params[f]) <= 1_048_576 for f in fields):
            raise refuse(-32602, "This operation takes a signed submission.")
        invalid = refuse(4100, "The binding token is not valid for this account.")
        token = params["bindingToken"].strip()
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != "cpb1": raise invalid
        expected = b64url(hmac.new(self.secret, f"cpb1.{parts[1]}".encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(expected, parts[2]): raise invalid
        try:
            decoded = json.loads(b64decode(parts[1]))
            op, state = decoded["operation"], decoded["state"]
            if op["audience"] != self.config["audience"] or op["operationId"] != params["operationId"] or op["requestId"] != params["requestId"]:
                raise ValueError("another operation")
            submitted_key, op_key = raw_key(params["publicKeyDer"]), raw_key(op["publicKeyDer"])
            issued, expires = ms_of(op["issuedAt"]), ms_of(op["expiresAt"])
        except (ValueError, KeyError, TypeError, AttributeError): raise invalid
        now = self.now()
        if issued > now + 30_000 or issued >= expires or expires - issued > (24 if purpose == "interactive-submission" else 7 * 24) * 3_600_000: raise invalid
        if now >= expires:  # checked before the claim: an earlier submission may have executed
            raise refuse(-32002, "The prepared operation expired and may already have been submitted; its outcome is unknown.")
        if namespace(op["partyId"]) != fingerprint(submitted_key) or op["publicKeyFingerprint"] != fingerprint(submitted_key) or op_key != submitted_key:
            raise invalid
        try:
            good = ed25519_verify(submitted_key, bytes.fromhex(op["payloadHex"]), b64decode(params["signatureBase64"]))
        except ValueError: good = False
        if not good: raise refuse(-32602, "The signature does not cover the prepared operation.")
        if op["purpose"] != purpose or op["partyId"] != party or submitted_key != key:
            raise refuse(4100, "The prepared operation belongs to another account.")
        return op, state

    def execute(self, party, key, params):
        op, state = self.verify(party, key, params, "interactive-submission")
        entry = self.table.get(state.get("preparedTransaction"))
        if entry is None or entry["hashHex"] != op["payloadHex"]:
            raise refuse(-32603, "The prepared operation does not match its transaction.", category="integrity")
        with self.lock:  # the claim: true the first time only
            first = op["operationId"] not in self.claims
            self.claims.add(op["operationId"])
        if not first: raise refuse(-32002, "This operation may already have been submitted; its outcome is unknown.")
        command_id = state["commandId"]
        answer = self.ledger["execute"].get(command_id, {})  # the participant, faked; handed over from here
        if "result" in answer: return {"commandId": command_id, **answer["result"]}
        if answer.get("error", {}).get("code") == -32003:
            raise Refusal(-32003, answer["error"]["message"], commandId=command_id, category="ledger-rejected")
        raise Refusal(-32002, "The transaction outcome is unknown; do not automatically resubmit.", commandId=command_id, category="unknown")

    def require_hint(self, party, key, party_hint):
        if party != f"{party_hint}::{fingerprint(key)}": raise refuse(-32602, "partyHint must be the account's party hint.")

    def find_party(self, party, key, params):
        if not isinstance(params, dict) or set(params) != {"partyHint"} or not bounded(params["partyHint"]): raise refuse(-32602, "findParty takes { partyHint }.")
        self.require_hint(party, key, params["partyHint"])
        hosted_here = self.participant.store.get(party)
        if hosted_here is False: raise refuse(-32000, "The party exists but is not hosted on this participant.", category="not-allowed")
        return {"partyId": party, "exists": hosted_here is not None}

    def list_parties(self, key, params):
        hints = params.get("hints", []) if isinstance(params, dict) and set(params) <= {"hints"} else None
        if not isinstance(hints, list) or len(hints) > 8 or not all(bounded(hint) and "::" not in hint for hint in hints):
            raise refuse(-32602, "listParties takes { hints? } with at most 8 party hints.")
        # The fake participant's list is whole, so the hints need no lookup of their own.
        found = [{"partyId": party, "partyHint": party.split("::")[0], "hostedHere": local} for party, local in list(self.participant.store.items()) if namespace(party) == fingerprint(key)]
        return {"parties": sorted(found, key=lambda entry: entry["partyHint"]), "complete": True}

    def prepare_party(self, party, key, params):
        if (not isinstance(params, dict) or not {"requestId", "partyHint"} <= set(params) <= {"requestId", "partyHint", "organization"}
                or not bounded(params["requestId"]) or not bounded(params["partyHint"])):
            raise refuse(-32602, "prepareParty takes { requestId, partyHint, organization? }.")
        party_hint = params["partyHint"]
        self.require_hint(party, key, party_hint)
        if "organization" in params: raise refuse(-32602, "Organization approval is not offered.")
        try:
            answer = self.participant.generate_topology(party_hint)
        except LedgerError: raise refuse(-32602, "The ledger could not prepare the party. The ledger found the command invalid.", category="invalid-command")
        transactions = answer["topologyTransactions"]
        if answer["partyId"] != party or answer["publicKeyFingerprint"] != fingerprint(key): raise refuse(-32603, "The ledger returned an invalid party topology.")
        try:
            payload_hex = check_topology(transactions, strict_base64(answer["multiHash"]), party, key, self.participant.uid)
        except ValueError:
            raise refuse(-32603, "The party topology could not be verified against the request; nothing was signed.", category="integrity")
        state = {"topologyTransactions": transactions, "partyHint": party_hint}
        return self.issue(party, key, "external-party-topology", params["requestId"], self.config["synchronizerId"], payload_hex, {"partyHint": party_hint}, state, self.now())

    def allocate_party(self, party, key, params):
        op, state = self.verify(party, key, params, "external-party-topology")
        try:
            transactions = state["topologyTransactions"]
            check_topology(transactions, bytes.fromhex(op["payloadHex"]), party, key, self.participant.uid)
        except (ValueError, KeyError, TypeError): raise refuse(-32603, "The prepared party operation does not match its topology.", category="integrity")
        try:  # not claimed: a repeat learns that the party already existed
            created = self.participant.allocate(transactions, params["signatureBase64"], op["publicKeyFingerprint"])
            outcome = "created" if created == party else None
        except LedgerError as error:  # INVALID_ARGUMENT proves nothing alone: the party must be there, hosted here
            outcome = "already-existed" if error.code == "INVALID_ARGUMENT" and self.participant.store.get(party) else None
        if outcome is None: raise Refusal(-32002, "The party allocation outcome is unknown.", category="unknown")
        return {"operationId": op["operationId"], "requestId": op["requestId"], "partyId": party, "outcome": outcome, "completedAt": iso(self.now())}

    def ledger_api(self, params):
        usage = "ledgerApi takes { requestMethod, resource, body?, query? }."
        if not isinstance(params, dict): raise refuse(-32602, usage)
        if "path" in params: raise refuse(4200, "ledgerApi path parameters are not supported: put the values in resource.")
        if not set(params) <= {"requestMethod", "resource", "body", "query"}: raise refuse(-32602, usage)
        method = params.get("requestMethod")
        if isinstance(method, str) and method.lower() == "get" and params.get("resource") == "/v2/state/ledger-end":
            if "body" in params: raise refuse(-32602, "ledger-end takes no body.")
            if params.get("query"): raise refuse(-32602, "ledger-end takes no query.")
            return self.ledger["reads"]["/v2/state/ledger-end"]
        raise refuse(4200, "This ledger read is not offered.")  # active-contracts and updates reads are not served by this stub

    def post(self, body, op):
        if not isinstance(body, dict) or set(body) != {"protocol", "version", "op", "account", "params"} or body["protocol"] != "canton-privy-rpc" or type(body["version"]) is not int or body["version"] != 1:
            raise Refusal(-32600, "Invalid request.")
        if op in PARTY_OPS and self.participant is None: raise Refusal(-32601, "Party onboarding is not offered.")
        party, key = self.account(body["account"])
        if op == "ledgerApi": return self.ledger_api(body["params"])
        if op == "listParties": return self.list_parties(key, body["params"])
        run = {"prepare": self.prepare, "execute": self.execute, "findParty": self.find_party, "prepareParty": self.prepare_party, "allocateParty": self.allocate_party}[op]
        return run(party, key, body["params"])

PARTY_OPS = {"findParty", "listParties", "prepareParty", "allocateParty"}
OPS = {"prepare", "execute", "ledgerApi"} | PARTY_OPS

class Handler(BaseHTTPRequestHandler):
    backend = None

    def answer(self, status, payload, headers=None):
        data = json.dumps(payload).encode()
        self.send_response(status)
        for name, value in {"content-type": "application/json; charset=utf-8", "cache-control": "no-store", **(headers or {})}.items():
            self.send_header(name, value)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def fail(self, error, headers=None):
        payload = {"code": error.code, "message": error.message, **({"data": error.data} if error.data else {})}
        self.answer(error.status, {"error": payload}, headers)

    def authenticated(self): return self.headers.get("authorization") == self.backend.config["authorization"]

    def do_GET(self):
        if not self.authenticated(): return self.fail(refuse(4100, "Unauthorized."))
        c = self.backend.config
        self.answer(200, {"protocol": "canton-privy-rpc", "version": 1, "audience": c["audience"], "networkId": c["networkId"], "onboarding": self.backend.participant is not None})

    def do_PUT(self):
        self.fail(refuse(-32600, "Use GET or POST.", 405), {"allow": "GET, POST"})

    do_DELETE = do_PATCH = do_PUT

    def do_POST(self):
        length = int(self.headers.get("content-length") or 0)
        if length > 4 * 1024 * 1024:
            while length > 0:  # drained, not kept, so the connection stays readable
                length -= len(self.rfile.read(min(length, 65536)) or b"x" * length)
            return self.fail(refuse(-32600, "The request body is too large.", 413))
        text = self.rfile.read(length)
        if not re.match(r"^application/json\s*(;|$)", self.headers.get("content-type") or "", re.I):
            return self.fail(refuse(-32600, "The request body must be application/json.", 415))
        try:
            body = json.loads(text)
        except ValueError: return self.fail(refuse(-32700, "The request body is not JSON."))
        op = body.get("op") if isinstance(body, dict) else None
        if op not in OPS: return self.fail(refuse(-32601, "Unknown operation."))
        if not self.authenticated(): return self.fail(refuse(4100, "Unauthorized."))
        try:
            self.answer(200, {"result": self.backend.post(body, op)})
        except Refusal as error:
            self.fail(error)

    def log_message(self, *args): pass

if __name__ == "__main__":
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8788)
    parser.add_argument("--vectors", type=Path, default=here.parent.parent / "docs" / "vectors")
    parser.add_argument("--onboarding", action="store_true", help="offer the party ops (onboarding: true)")
    args = parser.parse_args()
    Handler.backend = Backend(args.vectors, args.onboarding)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"canton-privy-rpc conformance server (Python) at http://127.0.0.1:{args.port}/rpc", flush=True)
    server.serve_forever()
