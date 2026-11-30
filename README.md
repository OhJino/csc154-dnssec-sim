# CSC 154 DNS Security Simulation

For this project, I used a small Python server and client to show how a client can check a DNS response before it accepts the address. The server signs the answers, and the client checks the signature using a key it already knows to trust. For this project, both instances run on the same machine and send JSON messages over UDP.

The server has two A records. `www.example.com` pointing to `192.168.1.10`, and `mail.example.com` pointing to `192.168.1.20`. Both records have a TTL of 60 seconds.

## Running the project

Use Python 3.10 or later and then run the commands from the project directory. The requirements file installs `cryptography==50.0.2`.

### Windows PowerShell

In the first terminal, create the virtual environment, install the dependency, and start the server.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe server.py
```

Leave that terminal open. The server will print `Trust-anchor fingerprint:`. Copy the 64-character value from your server instance, then in the second terminal, run the following and paste the fingerprint when prompted.

```powershell
Read-Host 'Paste trusted fingerprint' | Out-File -FilePath trusted_fingerprint.txt -Encoding ascii
.\.venv\Scripts\python.exe client.py www.example.com
```

Open another terminal to run a second client instance. It will use the same trust file because it comes from the same root directory. Run the following command:

```powershell
.\.venv\Scripts\python.exe client.py mail.example.com
```

### macOS or Linux

Start the server in the first terminal.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python server.py
```

In another terminal, run the following. Paste the fingerprint from the server instance when prompted.

```sh
.venv/bin/python -c 'from pathlib import Path; Path("trusted_fingerprint.txt").write_text(input("Paste trusted fingerprint: ").strip() + "\n", encoding="ascii")'
.venv/bin/python client.py www.example.com
```

Open a third terminal to attempt the second lookup.

```sh
.venv/bin/python client.py mail.example.com
```

### What you should see

The first lookup should print the following. 

```text
Query: www.example.com A
Validation passed. Address: 192.168.1.10
```

The second lookup should show `192.168.1.20` after validation.

```text
Query: mail.example.com A
Validation passed. Address: 192.168.1.20
```

To try searching an unknown name and an unsupported record type in PowerShell, run these two commands. On macOS or Linux, use `.venv/bin/python` in place of the Windows Python path.

```powershell
.\.venv\Scripts\python.exe client.py missing.example.com
.\.venv\Scripts\python.exe client.py www.example.com AAAA
```

The first request returns `Validation failed: UNKNOWN_NAME (unsigned server error)`.
The second request returns `Validation failed: UNSUPPORTED_TYPE (unsigned server error)`.
The client leaves out the address in both cases.

Press Ctl+C in the server terminal when you are done. The server saves its key pair in `keys/server_private.pem` and `keys/server_public.pem` and loads the same key on the next run.
If you replace the key pair, copy the new fingerprint from the trusted server console before updating the client trust file.

## How server and client work

The server listens on `127.0.0.1:53535` and handles requests one at a time. Each query and reply fits in one UDP packet. A query uses `DNS_QUERY` as its `type` and includes `name`, `record_type`, `transaction_id`, and `nonce`. The transaction ID is a random generated 64-bit value. The nonce is a fresh 128-bit random generated value the client generates for each query.

A successful `DNS_RESPONSE` has a `SUCCESS` status, an echoed `question`, answer fields, PEM public key (`public_key`), and the signature (`signature`). The server signs `name`, `record_type`, `address`, `ttl`, `key_id`, `inception`, `expiration`, `transaction_id`, and `nonce`. Both server and client use `canonical_data()` to put those fields in the same order and encode them as compact UTF-8 JSON. That gives the client the exact bytes it needs to verify the signature.
The server signs with RSA-2048, RSA-PSS, and SHA-256 for MGF1 and a 32-byte salt. It sends the signature as Base64 so it fits in the JSON reply.

When the reply comes back, the client instance checks the status, question, and IPv4 address. It compares the transaction ID and nonce with the ones it sent. The client also calculates the SHA-256 fingerprint of the returned key in DER SubjectPublicKeyInfo format. The fingerprint must match the value saved in `trusted_fingerprint.txt` and the reply's `key_id`.

The signature has a 60-second validity window. The client checks that the current time falls at or after `inception` and before `expiration` using Unix timestamps. The TTL is a separate field in the signed record. 
After these checks, the client verifies the signature and displays the address. The `type` and `status` fields are used to process the message.
The echoed `question` is checked against the original query. The public key is checked against the trust file.

For an unknown name or an unsupported type, the server returns an unsigned error with the question, transaction ID, and nonce. A malformed request gets a `MALFORMED_QUERY` status. The client treats these replies as errors.

## Testing

You can still run the tests with the server stopped. The first command runs the cryptography checks by themselves. The second runs those checks and the full set of response validation tests.

On Windows, run the following.

```powershell
.\.venv\Scripts\python.exe test_security.py crypto
.\.venv\Scripts\python.exe test_security.py
```

On macOS or Linux, run the following.

```sh
.venv/bin/python test_security.py crypto
.venv/bin/python test_security.py
```

The tests use replies made in the test script. They check key persistence and show that a valid reply passes. They also check that the client rejects changed records, bad or missing signatures, replacement keys, expired or future signatures, old replies sent against a new query, and invalid requests. A `PASS` line means the reply was accepted or rejected as expected.

## Project files

- `server.py` looks up records and sends signed replies.
- `client.py` sends queries and checks replies before displaying an address.
- `crypto_utils.py` handles keys, fingerprints, and signatures.
- `test_security.py` runs the cryptography and response validation checks.
- `requirements.txt` lists the Python dependency.
- `.gitignore` excludes generated keys, the local trust file, virtual environments, and Python caches.
