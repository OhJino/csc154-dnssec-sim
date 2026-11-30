import json
import secrets
import socket
import sys
import time
from ipaddress import IPv4Address
from pathlib import Path
from cryptography.exceptions import UnsupportedAlgorithm
from crypto_utils import SIGNED_FIELDS, fingerprint, load_public_key, verify_signature
from server import SERVER_ADDRESS

def make_query(name, record_type):
    # Format name & type, then give the query a random ID and nonce
    return {
        "type": "DNS_QUERY",
        "name": name.lower().removesuffix("."),
        "record_type": record_type.upper(),
        "transaction_id": secrets.token_hex(8),
        "nonce": secrets.token_hex(16),
    }

def validate_response(query, response, trusted_fingerprint):
    # Verify reply is successful before viewing record
    if not isinstance(response, dict) or response.get("type") != "DNS_RESPONSE":
        raise ValueError("Invalid response message type")
    status = response.get("status")
    if status in ("UNKNOWN_NAME", "UNSUPPORTED_TYPE", "MALFORMED_QUERY"):
        raise ValueError(f"{status} (unsigned server error)")
    if status != "SUCCESS":
        raise ValueError("Invalid response status")
    for field in SIGNED_FIELDS + ("question", "public_key", "signature"):
        if field not in response:
            raise ValueError(f"Missing response field: {field}")
    # Verify the record answers question and contains a valid IPv4 address
    if response["name"] != query["name"]:
        raise ValueError("Domain name mismatch")
    if response["record_type"] != query["record_type"] or response["record_type"] != "A":
        raise ValueError("Record type mismatch or unsupported type")
    address = response["address"]
    # Verify IP address is a valid IPv4 address string
    if not isinstance(address, str):
        raise ValueError("Invalid IPv4 address")
    try:
        IPv4Address(address)
    except ValueError:
        raise ValueError("Invalid IPv4 address") from None
    if type(response["ttl"]) is not int or response["ttl"] < 0:
        raise ValueError("Invalid TTL")
    # The txn ID and nonce tie this reply to the query
    if response["transaction_id"] != query["transaction_id"]:
        raise ValueError("Transaction identifier mismatch")
    if response["nonce"] != query["nonce"]:
        raise ValueError("Nonce mismatch")
    if response["question"] != query:
        raise ValueError("Original question mismatch")
    public_pem = response["public_key"]
    if not isinstance(public_pem, str):
        raise ValueError("Invalid public key")
    try:
        public_key = load_public_key(public_pem.encode("ascii"))
    except (ValueError, UnsupportedAlgorithm):
        raise ValueError("Invalid public key") from None
    # Trust the key from the reply ONLY if its fingerprint matches the one saved locally
    key_id = fingerprint(public_key)
    if key_id != trusted_fingerprint:
        raise ValueError("Public key fingerprint does not match the trust anchor")
    if response["key_id"] != key_id:
        raise ValueError("Key identifier mismatch")
    # A reply can pass once its signature is active and before it expires
    inception = response["inception"]
    expiration = response["expiration"]
    if type(inception) is not int or type(expiration) is not int or inception >= expiration:
        raise ValueError("Invalid signature validity period")
    now = int(time.time())
    if now < inception:
        raise ValueError("Signature is not yet valid")
    if now >= expiration:
        raise ValueError("Signature has expired")
    # Verify the signature over the reply fields before returning the address
    if not isinstance(response["signature"], str) or not verify_signature(response, public_key):
        raise ValueError("Invalid digital signature")
    return address

def main():
    if len(sys.argv) not in (2, 3):
        print("Usage: python client.py DOMAIN [RECORD_TYPE]", file=sys.stderr)
        return 2
    query = make_query(sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else "A")
    print(f"Query: {query['name']} {query['record_type']}", flush=True)


    # Load fingerprint set up separately from DNS exchange
    try:
        trusted_fingerprint = Path("trusted_fingerprint.txt").read_text(encoding="ascii").strip().lower()
        if len(trusted_fingerprint) != 64 or any(c not in "0123456789abcdef" for c in trusted_fingerprint):
            raise ValueError("Trust anchor must contain a 64-character SHA-256 fingerprint")
    except (OSError, ValueError) as error:
        print(f"Validation failed: Cannot load trusted_fingerprint.txt ({error})", file=sys.stderr)
        return 1
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            # Set timeout so client doesn't hang if the server is unreachable or fails to respond
            client.settimeout(3)
            client.connect(SERVER_ADDRESS)
            client.send(json.dumps(query).encode("utf-8"))
            packet = client.recv(65535)
        try:
            # Decode server reply and validate it against the query and fingerprint
            response = json.loads(packet.decode("utf-8"))
        except (ValueError, RecursionError):
            raise ValueError("Malformed response JSON") from None
        address = validate_response(query, response, trusted_fingerprint)
    except TimeoutError:
        print("Validation failed: Server response timed out", file=sys.stderr)
        return 1
    except (OSError, ValueError) as error:
        print(f"Validation failed: {error}", file=sys.stderr)
        return 1
    print(f"Validation passed. Address: {address}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
