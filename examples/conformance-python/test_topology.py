#!/usr/bin/env python3
"""Checks server.py's topology decoder and multi-hash against docs/vectors/topology.json.

    python3 examples/conformance-python/test_topology.py
"""
import base64, json, unittest
from pathlib import Path

from server import Undecodable, canton_hash, decode_topology, strict_base64, topology_multi_hash

VECTORS = json.loads((Path(__file__).resolve().parents[2] / "docs" / "vectors" / "topology.json").read_text())

def as_vector(found):
    """A decoded topology, written as the vectors write it."""
    keys = found["party_signing_keys"]
    return {
        **{name: found[name] for name in ("version", "operation", "serial", "party", "threshold")},
        "participants": [{"participantUid": h["participant_uid"], **{k: v for k, v in h.items() if k != "participant_uid"}} for h in found["participants"]],
        "partySigningKeys": {
            "keys": [{"format": k["format"], "publicKeyBase64": base64.b64encode(k["public_key"]).decode(), "usage": k["usage"], "keySpec": k["key_spec"]} for k in keys["keys"]],
            "threshold": keys["threshold"],
        },
    }

class TopologyVectors(unittest.TestCase):
    def test_decoded(self):
        for case in VECTORS["decoded"]:
            with self.subTest(case["id"]):
                data = strict_base64(case["transactionBase64"])
                self.assertEqual(as_vector(decode_topology(data)), case["fields"])
                self.assertEqual(canton_hash(11, data).hex(), case["transactionHashHex"])
                self.assertEqual(topology_multi_hash([data]).hex(), case["multiHashHex"])

    def test_multi_hashes(self):
        for case in VECTORS["multiHashes"]:
            with self.subTest(case["id"]):
                self.assertEqual(topology_multi_hash([strict_base64(t) for t in case["transactionsBase64"]]).hex(), case["multiHashHex"])

    def test_refused_encodings(self):
        for case in VECTORS["refusedEncodings"]:
            with self.subTest(case["name"]), self.assertRaises(Undecodable):
                decode_topology(strict_base64(case["transactionBase64"]))

if __name__ == "__main__":
    unittest.main()
