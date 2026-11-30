import base64
import hashlib
import json
from pathlib import Path
from tempfile import NamedTemporaryFile
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

# Server instance signs a subset of response fields for clients to verify authenticity & integrity of the record
SIGNED_FIELDS = (
    "name", "record_type", "address", "ttl", "key_id",
    "inception", "expiration", "transaction_id", "nonce",
)
# PSS padding for RSA signature generation
SIGNATURE_PADDING = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH
)

def load_or_create_key_pair(directory):
    directory.mkdir(mode=0o700, exist_ok=True)
    private_path = directory / "server_private.pem"
    # Load saved key on restart. Generate ONLY if the key file is missing
    try:
        private_pem = private_path.read_bytes()
    except FileNotFoundError:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        # Finish writing key before moving it into place to protect against interrupted writes
        key_file = NamedTemporaryFile(dir=directory, delete=False)
        temp_path = Path(key_file.name)
        try:
            with key_file:
                # Write private key with restrictive permissions so only server instance has access to it
                key_file.write(private_pem)
            temp_path.replace(private_path)
        finally:
            # Clean up temp file
            temp_path.unlink(missing_ok=True)
    else:
        private_key = serialization.load_pem_private_key(private_pem, password=None)
        # Validate the loaded key is RSA and has a minimum size of 2048 bits
        if not isinstance(private_key, rsa.RSAPrivateKey) or private_key.key_size < 2048:
            raise ValueError("Server signing key must be RSA with at least 2048 bits")
    # Export public half for signature verification and keep private half on server instance
    public_key = private_key.public_key()
    public_pem = public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    (directory / "server_public.pem").write_bytes(public_pem)
    return private_key, public_key

def load_public_key(public_pem):
    public_key = serialization.load_pem_public_key(public_pem)
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 2048:
        raise ValueError("Public key must be RSA with at least 2048 bits")
    return public_key

def fingerprint(public_key):
    # Hash key's binary format so different PEM formatting gives the same fingerprint
    public_der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(public_der).hexdigest()

def canonical_data(response):
    # Sort signed fields and use fixed separators so server and client can reference the same byte order
    signed_fields = {field: response[field] for field in SIGNED_FIELDS}
    return json.dumps(signed_fields, sort_keys=True, separators=(",", ":")).encode("utf-8")

def sign_response(response, private_key):
    signature = private_key.sign(canonical_data(response), SIGNATURE_PADDING, hashes.SHA256())
    # Base64 turns signature bytes into json text
    return base64.b64encode(signature).decode("ascii")

def verify_signature(response, public_key):
    # Rebuild bytes from fields so changes break signature verification
    try:
        signature = base64.b64decode(response["signature"], validate=True)
        public_key.verify(signature, canonical_data(response), SIGNATURE_PADDING, hashes.SHA256())
    except (InvalidSignature, ValueError):
        return False
    return True
