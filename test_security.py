import base64
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from crypto_utils import fingerprint, load_or_create_key_pair, load_public_key
from crypto_utils import sign_response, verify_signature

def test_cryptography():
    with TemporaryDirectory() as temp_dir:
        keys = Path(temp_dir) / "server"
        private_key, public_key = load_or_create_key_pair(keys)
        _, wrong_key = load_or_create_key_pair(Path(temp_dir) / "other")
        response = {
            "name": "www.example.com",
            "record_type": "A",
            "address": "192.168.1.10",
            "ttl": 60,
            "key_id": fingerprint(public_key),
            "inception": 1000,
            "expiration": 1060,
            "transaction_id": "test-id",
            "nonce": "test-nonce",
        }
        # Start with a signature that verifies so we have a baseline for the rejection checks
        response["signature"] = sign_response(response, private_key)
        assert verify_signature(response, public_key)
        print("PASS: Valid signature accepted")
        # Reload the saved keys to check that a restart keeps the same signing identity
        reloaded_private, reloaded_public = load_or_create_key_pair(keys)
        exported_public = load_public_key((keys / "server_public.pem").read_bytes())
        assert fingerprint(reloaded_public) == fingerprint(exported_public) == response["key_id"]
        reloaded_signature = sign_response(response, reloaded_private)
        assert verify_signature(dict(response, signature=reloaded_signature), public_key)
        print("PASS: Key pair persists and exported public key matches")
        # Change one signed field at a time. The original signature should fail each time
        changes = {
            "name": "mail.example.com",
            "record_type": "AAAA",
            "address": "192.168.1.20",
            "ttl": 61,
            "key_id": fingerprint(wrong_key),
            "inception": 1001,
            "expiration": 1061,
            "transaction_id": "other-id",
            "nonce": "other-nonce",
        }
        for field, new_value in changes.items():
            assert not verify_signature(dict(response, **{field: new_value}), public_key), field
            print(f"PASS: Signature rejects modified {field}")
        # Try the wrong public key and a damaged signature. Both should fail verification
        assert not verify_signature(response, wrong_key)
        print("PASS: Signature rejects incorrect public key")
        signature = bytearray(base64.b64decode(response["signature"]))
        signature[-1] ^= 1
        corrupted = dict(response, signature=base64.b64encode(signature).decode("ascii"))
        assert not verify_signature(corrupted, public_key)
        print("PASS: Corrupted signature rejected")

def expect_rejection(label, query, response, trusted_fingerprint, reason):
    # import validate_response to test w/o opening socket
    from client import validate_response
    # Check the error message so we know which validation step rejected the reply
    try:
        validate_response(query, response, trusted_fingerprint)
    except ValueError as error:
        assert str(error) == reason, f"{label}: expected {reason!r}, got {str(error)!r}"
    else:
        raise AssertionError(f"{label}: invalid response was accepted")
    print(f"PASS: {label} rejected ({reason})")

def test_validation():
    # Import client to validate the server's response and to make a query
    # Import server to answer a query and sign the response
    from client import make_query, validate_response
    from server import answer_query
    with TemporaryDirectory() as temp_dir:
        keys = Path(temp_dir) / "server"
        private_key, public_key = load_or_create_key_pair(keys)
        public_pem = (keys / "server_public.pem").read_text(encoding="ascii")
        key_id = fingerprint(public_key)
        # Use server and client functions to check a valid reply without opening a socket
        query = make_query("www.example.com", "A")
        response = answer_query(query, private_key, public_pem, key_id)
        assert validate_response(query, response, key_id) == "192.168.1.10"
        print("PASS: Valid DNS response accepted")
        changes = (
            ("type", "DNS_QUERY", "Invalid response message type"),
            ("status", "BOGUS", "Invalid response status"),
            ("name", "mail.example.com", "Domain name mismatch"),
            ("record_type", "AAAA", "Record type mismatch or unsupported type"),
            ("address", "192.168.1.20", "Invalid digital signature"),
            ("address", "999.168.1.10", "Invalid IPv4 address"),
            ("ttl", True, "Invalid TTL"),
            ("transaction_id", "wrong-id", "Transaction identifier mismatch"),
            ("nonce", "wrong-nonce", "Nonce mismatch"),
            ("question", dict(query, name="mail.example.com"), "Original question mismatch"),
            ("key_id", "wrong-id", "Key identifier mismatch"),
            ("public_key", "not PEM", "Invalid public key"),
        )
        for field, new_value, reason in changes:
            changed = dict(response, **{field: new_value})
            expect_rejection(f"Modified {field}", query, changed, key_id, reason)
        # The client requires a valid signature, so either damaged or missing signatures fail
        signature = bytearray(base64.b64decode(response["signature"]))
        signature[-1] ^= 1
        corrupted = dict(response, signature=base64.b64encode(signature).decode("ascii"))
        expect_rejection("Corrupted signature", query, corrupted, key_id, "Invalid digital signature")
        unsigned = response.copy()
        del unsigned["signature"]
        expect_rejection("Missing signature", query, unsigned, key_id, "Missing response field: signature")
        # A reply can have a valid signature and still come from a key not trusted by the client
        other_keys = Path(temp_dir) / "other"
        other_private, other_public = load_or_create_key_pair(other_keys)
        other_pem = (other_keys / "server_public.pem").read_text(encoding="ascii")
        other_id = fingerprint(other_public)
        trust_error = "Public key fingerprint does not match the trust anchor"
        expect_rejection("Incorrect trust anchor", query, response, other_id, trust_error)
        expect_rejection("Replaced public key", query, dict(response, public_key=other_pem), key_id, trust_error)
        substituted = answer_query(query, other_private, other_pem, other_id)
        assert verify_signature(substituted, other_public)
        expect_rejection("Response signed by replacement key", query, substituted, key_id, trust_error)
        # Sign replies with trusted key so rejections come only from time checks
        now = int(time.time())
        periods = (
            ("Expired signature", now - 120, now - 60, "Signature has expired"),
            ("Future signature", now + 60, now + 120, "Signature is not yet valid"),
            ("Reversed validity period", now + 60, now - 60, "Invalid signature validity period"),
        )
        for label, inception, expiration, reason in periods:
            timed = dict(response, inception=inception, expiration=expiration)
            timed["signature"] = sign_response(timed, private_key)
            assert verify_signature(timed, public_key)
            expect_rejection(label, query, timed, key_id, reason)
        # Keep txn ID so the new nonce is what exposes replay attempts
        new_query = make_query(query["name"], query["record_type"])
        new_query["transaction_id"] = query["transaction_id"]
        expect_rejection("Replay against a new query", new_query, response, key_id, "Nonce mismatch")

        # Returns errors without giving the client an address to accept
        errors = (
            ("Unknown name", make_query("missing.example.com", "A"), "UNKNOWN_NAME"),
            ("Unsupported type", make_query("www.example.com", "AAAA"), "UNSUPPORTED_TYPE"),
            ("Malformed query", {"type": "DNS_QUERY"}, "MALFORMED_QUERY"),
        )
        for label, invalid_query, status in errors:
            error = answer_query(invalid_query, private_key, public_pem, key_id)
            assert error["status"] == status
            assert "address" not in error and "signature" not in error and "public_key" not in error
            expect_rejection(label, invalid_query, error, key_id, f"{status} (unsigned server error)")

if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["crypto"]):
        sys.exit("Usage: python test_security.py [crypto]")
    test_cryptography()
    if len(sys.argv) == 1:
        test_validation()
