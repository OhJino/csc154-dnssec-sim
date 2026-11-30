import json
import socket
import sys
import time
from pathlib import Path
from cryptography.exceptions import UnsupportedAlgorithm
from crypto_utils import fingerprint, load_or_create_key_pair, sign_response

# SERVER_ADDRESS: The IP address and port number where the server listens for incoming UDP queries
# RECORDS: A dictionary mapping domain names to their corresponding IPv4 addresses for known A records
# RECORD_TTL: The time-to-live (TTL) value in seconds for the DNS records, indicating how long clients can cache the response
# SIGNATURE_LIFETIME: The duration in seconds for which the server's signature on a response is considered valid, after which clients should reject stale answers
# QUERY_FIELDS: A dictionary defining the expected fields in a DNS query along with their maximum allowed lengths, used for validating incoming queries
SERVER_ADDRESS = ("127.0.0.1", 53535)
RECORDS = {"www.example.com": "192.168.1.10", "mail.example.com": "192.168.1.20"}
RECORD_TTL = 60
SIGNATURE_LIFETIME = 60
QUERY_FIELDS = {"name": 253, "record_type": 16, "transaction_id": 64, "nonce": 64}

def answer_query(query, private_key, public_pem, key_id):
    # Validate query fields and return a signed response or error status
    response = {"type": "DNS_RESPONSE", "status": "MALFORMED_QUERY"}
    if not isinstance(query, dict) or query.get("type") != "DNS_QUERY":
        return response
    question = {"type": "DNS_QUERY"}
    # Validate each field against its maximum length and type. If any field is invalid, return a malformed query response
    for field, max_length in QUERY_FIELDS.items():
        value = query.get(field)
        if not isinstance(value, str) or not 0 < len(value) <= max_length:
            return response
        question[field] = value
    # Echo the question and the identifiers so the client can match the reply to its query
    response.update(
        question=question,
        transaction_id=question["transaction_id"],
        nonce=question["nonce"],
    )
    # Only a known A record gets a signed answer. Errors carry a status without an address
    if question["record_type"] != "A":
        response["status"] = "UNSUPPORTED_TYPE"
        return response
    address = RECORDS.get(question["name"])
    if address is None:
        response["status"] = "UNKNOWN_NAME"
        return response
    # Short lifetime so the client rejects stale answers
    now = int(time.time())
    # Update response with record data, key ID, public key, and validity period
    response.update(
        status="SUCCESS",
        name=question["name"],
        record_type=question["record_type"],
        address=address,
        ttl=RECORD_TTL,
        key_id=key_id,
        public_key=public_pem,
        inception=now,
        expiration=now + SIGNATURE_LIFETIME,
    )
    # Sign record, key ID, times, txn id, and nonce w/private key
    response["signature"] = sign_response(response, private_key)
    return response

def main():
    try:
        # Open a UDP socket and bind it to the server IP. Load or create the server's RSA key pair for signing responses
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
            server.bind(SERVER_ADDRESS)
            # Reuse signing key so the client's saved fingerprint stays valid even after server restart
            keys = Path("keys")
            private_key, public_key = load_or_create_key_pair(keys)
            public_pem = (keys / "server_public.pem").read_text(encoding="ascii")
            key_id = fingerprint(public_key)
            host, port = SERVER_ADDRESS
            # Print server info
            print(f"Listening on {host}:{port} (UDP)")
            print("Public key: keys/server_public.pem")
            print(f"Trust-anchor fingerprint: {key_id}", flush=True)

            # Read one JSON query and send one reply before handling the next request
            while True:
                packet, peer = server.recvfrom(65535)
                try:
                    # Decode incoming packet and validate if it is a DNS query
                    query = json.loads(packet.decode("utf-8"))
                except (ValueError, RecursionError):
                    query = None
                response = answer_query(query, private_key, public_pem, key_id)
                server.sendto(json.dumps(response).encode("utf-8"), peer)
                question = response.get("question")
                status = response["status"]
                if question is None:
                    print(f"Malformed query from {peer[0]}:{peer[1]} -> {status}", flush=True)
                else:
                    print(
                        f"Query {question['name']!r} {question['record_type']!r} from "
                        f"{peer[0]}:{peer[1]} -> {status}", flush=True
                    )
    except KeyboardInterrupt:
        # handle Ctrl + C
        print("Server stopped")
        return 0
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as error:
        print(f"Server error: {error}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
