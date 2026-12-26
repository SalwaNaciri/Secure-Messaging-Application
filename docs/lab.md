# Isolated Docker lab and traffic-capture evidence

This lab runs the real relay server, the real client flow and a packet capture
inside Docker Compose on an internal network. It is a **TLS-off** lab used only
to collect synthetic traffic-capture evidence; it is not a production
deployment.

## Reproduce with one command

From the repository root, with the virtual environment active:

```bash
source .venv/Scripts/activate
python scripts/run_lab.py
```

The script creates `results/lab/`, builds and starts the `tls-off` server and
capture services, waits until `tcpdump` reports that it is listening before
starting the client container, runs the synthetic client flow while all port
8443 traffic is captured, runs `scripts/analyze_capture.py`, verifies the
evidence, and always tears the lab down with
`docker compose --profile tls-off down -v --remove-orphans`.
It exits non-zero if isolation is not `all_blocked`, the canary is not
delivered, the capture is empty or incomplete (missing the HTTP register/login
requests, WebSocket upgrade, or synthetic credential evidence), the canary
appears in clear text, or the visible synthetic credentials are not reported
honestly.

Generated evidence in `results/lab/`:

- `capture-tls-off.pcap` — packet capture of the synthetic run;
- `runner.log` — client-container flow log (canary redacted);
- `isolation.json` — external TCP/DNS isolation checks;
- `analysis.json` — analyzer report.

Verify the evidence hashes:

```bash
python scripts/verify_manifest.py
```

`results/manifest.sha256` covers both `results/attacks/` and `results/lab/`.

## What the lab proves

- The lab network is Docker-internal (`internal: true`); the client container
  cannot reach external TCP or DNS targets (`all_blocked=true`).
- Two synthetic users, `alice` and `bob`, register, log in, pin each other's
  fingerprints and exchange one synthetic canary message through the real CLI
  inbox.
- The capture container shares the server's network namespace, so it sees the
  server/client traffic on the internal lab network. It has no host networking
  and no published ports.
- With TLS off, the message payload (the signed envelope) is ciphertext and
  the plaintext canary does not appear in the captured payloads
  (`canary_found=false`). However, the synthetic lab password and session
  tokens ARE visible in clear in the HTTP register/login request bodies, the
  login response body, bearer headers and the WebSocket `auth` frame
  (WebSocket client masking is not encryption), and metadata (usernames,
  endpoints, HTTP request lines and WebSocket upgrades) is visible on the
  wire. The analyzer reports `tls: "off"`, lists the visible metadata, and
  reports the synthetic credentials explicitly under `visible_secrets` with
  `classification: "synthetic"`. It never hides or redacts them. This is
  expected for synthetic lab values and is why TLS is required for real use
  (issues #36, #12, #72).

## What the lab does not prove

- **TLS is OFF in this run.** The `tls-on` profile is only a placeholder; this
  lab does not test certificates, TLS termination or downgrade behavior.
- **Credentials and metadata are not hidden without TLS.** Usernames,
  endpoints, HTTP request lines, traffic timing, the synthetic test password
  and synthetic session tokens are visible in clear in the committed pcap.
  Message payloads remain ciphertext and the canary is not visible, but
  transport credentials and metadata require TLS (issues #36, #12, #72).
  `runner.log` and `isolation.json` still contain no passwords, tokens,
  private keys or canary.
- **No Internet access is tested as a security boundary only.** The internal
  network blocks outbound access; it is not a general network-isolation proof
  for arbitrary host configurations.
- **No real data, private keys or production claims.** All users, passwords,
  messages and canaries are synthetic. The lab does not prove forward secrecy,
  endpoint security or resistance to a compromised host.

## Capture details

- The capture container runs `tcpdump` on the server's network namespace and
  writes `/results/capture-${LAB_RUN_ID:-manual}.pcap` with a full
  `tcp port 8443` filter, so the committed pcap contains the complete HTTP
  flow (register, login, `/me`, key publication) and WebSocket handshakes as
  well as the synthetic envelope and metadata. It therefore includes the
  synthetic lab password and session tokens in clear, as expected with TLS
  off.
- The capture service logs `capture: listening on port 8443` and touches
  `/tmp/capture-ready` only after `tcpdump` reports that it is listening;
  `scripts/run_lab.py` starts the client only after that readiness line is
  observed, which prevents a startup race from truncating the flow.
- WebSocket compression is disabled in the lab flow (`compression=None` in
  `scripts/lab_runner.py`) so the JSON envelope, including the base64
  `ciphertext` field, is visible in the capture for the analyzer's positive
  control. Without this, `permessage-deflate` hides the JSON field even though
  TLS is off. The plaintext canary is still protected by the application-layer
  ciphertext.
- The client retries a send when the server reports `recipient_offline`
  because Bob's inbox may still be connecting. A normal run can therefore show
  `send: alice -> bob delivered=true attempts=2`; this is an intentional retry,
  not a duplicate delivery.
- `scripts/run_lab.py` creates `results/lab/` with
  `mkdir(parents=True, exist_ok=True)` before starting the capture service.
  Cleanup removes only stale generated files inside `results/lab/` and never
  removes the directory itself.
