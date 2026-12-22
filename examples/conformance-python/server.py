#!/usr/bin/env python3
"""A canton-privy-rpc v1 conformance server, Python standard library only, written from docs/wire-spec.md. It computes
the configuration, envelope checks, binding tokens, expiry, clock skew, signatures and claim-once replay; it fakes the
participant (docs/vectors/ledger-fixtures) and the Canton hash (a lookup in docs/vectors/prepared-transactions.json)."""
import argparse, base64, hashlib, hmac, json, re, threading, time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# ---- Ed25519 verification (RFC 8032) ----------------------------------------------------------------------------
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

# ---- Encodings, keys, parties ------------------------------------------------------------------------------------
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

def fingerprint(key): return "1220" + hashlib.sha256((12).to_bytes(4, "big") + key).hexdigest()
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

# ---- Errors --------------------------------------------------------------------------------------------------------
HTTP = {4100: 401, -32700: 400, -32600: 400, -32601: 404, -32602: 400, -32000: 400, -32005: 429}

class Refusal(Exception):
    def __init__(self, code, message, status=None, **data):
        super().__init__(message)
        self.code, self.message, self.data = code, message, data
        self.status = status or HTTP.get(code, 500)

def refuse(code, message, status=None, **data):
    """A refusal before the ledger was handed anything: submitted false (never with -32002)."""
    return Refusal(code, message, status, **data) if code == -32002 else Refusal(code, message, status, submitted=False, **data)

# ---- The server ----------------------------------------------------------------------------------------------------
class Backend:
    def __init__(self, vectors):
        load = lambda name: json.loads((vectors / name).read_text())
        self.config = load("conformance.json")
        self.ledger = load("ledger-fixtures/conformance.json")
        self.table = {t["preparedTransaction"]: t for t in load("prepared-transactions.json")["transactions"]}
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

    def execute(self, party, key, params):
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
        if issued > now + 30_000 or issued >= expires or expires - issued > 24 * 3_600_000: raise invalid
        if now >= expires:  # checked before the claim: an earlier submission may have executed
            raise refuse(-32002, "The prepared operation expired and may already have been submitted; its outcome is unknown.")
        if namespace(op["partyId"]) != fingerprint(submitted_key) or op["publicKeyFingerprint"] != fingerprint(submitted_key) or op_key != submitted_key:
            raise invalid
        try:
            good = ed25519_verify(submitted_key, bytes.fromhex(op["payloadHex"]), b64decode(params["signatureBase64"]))
        except ValueError: good = False
        if not good: raise refuse(-32602, "The signature does not cover the prepared operation.")
        if op["purpose"] != "interactive-submission" or op["partyId"] != party or submitted_key != key:
            raise refuse(4100, "The prepared operation belongs to another account.")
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
        if op in ("findParty", "listParties", "prepareParty", "allocateParty"): raise Refusal(-32601, "Party onboarding is not offered.")
        party, key = self.account(body["account"])
        if op == "ledgerApi": return self.ledger_api(body["params"])
        return self.prepare(party, key, body["params"]) if op == "prepare" else self.execute(party, key, body["params"])

OPS = {"prepare", "execute", "ledgerApi", "findParty", "listParties", "prepareParty", "allocateParty"}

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
        self.answer(200, {"protocol": "canton-privy-rpc", "version": 1, "audience": c["audience"], "networkId": c["networkId"], "onboarding": False})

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
    args = parser.parse_args()
    Handler.backend = Backend(args.vectors)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"canton-privy-rpc conformance server (Python) at http://127.0.0.1:{args.port}/rpc", flush=True)
    server.serve_forever()
