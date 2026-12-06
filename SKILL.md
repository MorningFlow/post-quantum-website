---
name: post-quantum-website
description: Audit and fix a website's post-quantum TLS readiness. Checks hybrid ML-KEM key exchange (X25519MLKEM768) and whether the certificate chain contains a P-256 CA key (Chrome has announced it will distrust those chains), then applies the right fix for wherever TLS actually terminates (managed CDN/host, nginx, Apache, Caddy, HAProxy, Node.js, Kubernetes ingress, config in a repo) and proves it with a before/after run. Use for "is my site quantum safe", "enable ML-KEM", "post-quantum TLS", "Chrome P-256 certificate", "move my certificate chain off P-256", or any domain plus "ready for the Chrome change?".
---

# post-quantum-website

Two independent problems, two independent checks. Never assume one answer implies the other:

| | What | Why it matters | Fix lives in |
|---|---|---|---|
| **A. Key exchange** | Server selects hybrid `X25519MLKEM768` | Stops "record now, decrypt later" attacks on today's traffic | The TLS terminator's software and config |
| **B. Certificate chain** | No **CA** certificate on the path to the root uses a P-256 key | Chrome Root Program announced it will stop trusting such chains. See `references/chrome-p256-policy.md` | The CA / chain you obtain, not the server config |

A P-256 key on the site's **own** (leaf) certificate is not affected by the announced change (Chrome says it may restrict leaf keys later, so don't call it future-proof). P-384 is a stronger classical key, not post-quantum. Post-quantum *certificates* are not deployable yet; do not promise them.

## How to work: detect, classify, branch

Do not walk through a fixed checklist. Gather facts first, then pick the lane that matches.

### 1. Read the request and infer intent. Ask only what you cannot infer

| Signal in the request | Intent | Behaviour |
|---|---|---|
| "is my site...", "check", "ready for...", only a domain | **Audit** | Run checks, report, **change nothing**. Offer the fix at the end. |
| "make it...", "enable", "fix", "move my cert" | **Fix** | Audit, then apply the lane's fix after the approvals below. |
| "why / what is ML-KEM / should I care" | **Explain** | Answer from this file; run the audit only if a domain is given. |

Needed inputs: the hostname(s) and, for a fix, how the user can change things (see lane). If the project folder is already open and contains nginx/Caddy/Apache/HAProxy configs, compose files, Kubernetes manifests, Terraform or a hosting config, **look there first**: hostnames, the TLS terminator and the cert source are usually answerable from the repo. Ask only for what remains.

Check **every** hostname that serves users (apex, `www`, `api`, `app`, ...). They often terminate TLS in different places. Also ask whether the certificate is from a **public CA** or a **private/internal PKI**. The announced rule appears to concern chains to Chrome Root Store roots only, which is a reading of the notice, not something it states; say so and point to the primary text.

### 2. Gather evidence (read-only)

```bash
# SKILL_DIR = this skill's base directory (where this SKILL.md lives), NOT the user's project folder.
# Use python3 on macOS/Linux, python or py -3 on Windows.
python3 "$SKILL_DIR/scripts/pq_check.py" example.com www.example.com          # human report
python3 "$SKILL_DIR/scripts/pq_check.py" example.com --json                    # for further processing
python3 "$SKILL_DIR/scripts/pq_check.py" example.com --connect 203.0.113.10    # one specific origin/node, correct SNI
```

Run it **from the machine you are working on, against the public hostname**: it is an outside-in client test, so it does not need to run on the server (never install Python on a server just for this). Needs only Python 3.11+ (the tested range, 3.11 to 3.13) and, for the chain half, any `openssl` CLI (1.1.1 or newer); if either is missing, say so and fall back to a browser (padlock > certificate; DevTools > Security) rather than guessing. **Local OpenSSL version does not matter for the key-exchange half**: the script sends a hand-built Chrome-like TLS 1.3 ClientHello (hybrid listed first, with key shares for both the hybrid and X25519) and reads which group the server selects, so an old local OpenSSL can never be mistaken for a server failure.

Interpret statuses exactly:

| Status | Meaning | Not the same as |
|---|---|---|
| `PQ_ON` | Server selected X25519MLKEM768 | |
| `PQ_OFF` | Server asked for a retry with X25519 or aborted: it does not select the hybrid | "the site is insecure": classical TLS 1.3 is still fine today |
| `NO_TLS13` | No TLS 1.3, so ML-KEM is impossible | |
| `UNREACHABLE` / `INCONCLUSIVE` | Could not test. **Report that**, never as a fail | A pass or a fail |
| chain `P256_CA_FOUND` | A CA cert (or the resolved root) has a P-256 key | P-256 leaf |
| chain `ROOT_UNRESOLVED` | Root not found in local trust store; root key unchecked | A pass |
| chain `CLEAN` | No P-256 CA on the served path plus resolved root | A guarantee for every path a client might build |

The script checks the chain the server sends **and** the path to a root, and also forces an ECDSA-only and an RSA-only handshake, because dual-certificate servers present different chains per client capability. Chrome negotiates ECDSA when offered, so **the ECDSA chain is the one that matters most**; an RSA-only chain being clean does not fix a P-256 CA on the ECDSA chain (but see "Fix B" option 2).

Optional cross-check if the machine has OpenSSL 3.5+ (`openssl version`): `openssl s_client -connect HOST:443 -servername HOST -groups X25519MLKEM768 </dev/null 2>&1 | grep -i "negotiated\|group"`. Only trust a negative from this after confirming the local version, never otherwise.

### 3. Classify where TLS terminates, per hostname

Use `platform hints`, the `server` header, DNS/IPs, the repo, and what the user says. Only the **edge that browsers connect to** decides the Chrome-facing result; the edge-to-origin leg is a separate (lower-priority) question, test it with `--connect <origin-ip>` if the origin is public.

| Lane | When | What you can do |
|---|---|---|
| **M. Managed edge** | CDN / PaaS / static host / load balancer terminates TLS (Cloudflare, Vercel, Netlify, GitHub Pages, CloudFront, Fly, Render, cloud load balancers, ...) | Report findings. Look up the provider's **current** docs for PQ key exchange and CA/chain choice and walk the user through the dashboard setting. **Do not state setting names you have not confirmed in current docs.** Many edges already offer hybrid by default, which the check will show. |
| **S. Shell on the server** | User can run commands on the TLS terminator | Detect software and **runtime** TLS library version, edit with backup, test config, reload with approval. See `references/fixes-by-platform.md`. |
| **R. Config in a repo** | nginx conf, compose file, Helm/ingress, Terraform, Ansible, Dockerfile in the open folder | Edit **the repo**, not the live server. Show the diff; the rollout is the user's pipeline. Prefer fixing the image/base/library version over patching a running container. |
| **H. Handoff** | No access (client's site, third-party host, corporate IT) | Produce a short, accurate request the owner can act on: what was found, the exact change, how to verify. |

A host can need different lanes for A and B (e.g. key exchange fixed in nginx on the server, certificate chain chosen in the CA/ACME client).

### 4. Fix A: hybrid key exchange. The runtime library version decides

First find the **TLS library the process actually runs with**, not just what it was built against (`nginx -V` shows build and, on recent builds, run versions; `ldd $(which nginx) | grep -i ssl`; `openssl version`; `node -p process.versions.openssl`; `go version -m <binary>` for Go servers; container base image).

| Situation | Action |
|---|---|
| Already `PQ_ON` | Nothing to fix. Say so. |
| Library ≥ OpenSSL 3.5 (or Go ≥ 1.24, BoringSSL/AWS-LC with the hybrid, recent Envoy/Traefik) **and the config does not restrict groups** | Often on by default. If the check says `PQ_OFF`, hunt for what restricts groups: an explicit curve/group directive, a crypto policy, a proxy in front, or a stale process (never reloaded). |
| Library ≥ 3.5 **and the config sets an explicit group list** | An explicit list **replaces** the library defaults, so a classical-only list silently disables the hybrid and `nginx -t` still passes. Either **remove** the directive or **prepend** `X25519MLKEM768`, keeping classical groups after it so non-PQ clients still connect. |
| Library < 3.5 (e.g. OpenSSL 3.0/3.2) | **Adding the hybrid group name will make some servers fail to start** (nginx reports a curve-list error). Do not add it. The fix is a library/package/base-image upgrade or a newer build; propose the upgrade path for the user's distro/image and which restart is needed. |
| Behind a TLS-terminating proxy/CDN | The fix belongs on that tier. |

Rules for every key-exchange change: keep classical fallback groups (never make it PQ-only), back up the file first, run the server's config test, and **ask before reloading/restarting anything production**. Snippets per server are in `references/fixes-by-platform.md`; treat them as patterns and confirm with the after-check.

### 5. Fix B: certificate chain. Chains come from the CA, not the server config

The leaf key *curve* is irrelevant to this rule, so changing `--elliptic-curve` alone fixes nothing. What changes the chain is **which CA/intermediate issues**, which depends on the CA and sometimes on the **key type** of the leaf. Options, cheapest first:

1. **Ask the CA / ACME client for a chain without a P-256 CA.** Inspect, don't assume which intermediates are which: re-run the check and read the key column. With ACME CAs check for an alternate-chain / profile option in the client (e.g. certbot's `--preferred-chain`) or the CA's current chain page. **Renewing with identical settings from the same CA returns the same chain, so auto-renewal alone fixes nothing.**
2. **Switch the leaf to RSA** (`--key-type rsa`), which on many CAs selects their RSA intermediates and roots. The check's `rsa-only` row shows what that chain looks like before you commit. Trade-offs: larger handshake and more server CPU, and some very old/embedded clients differ. Offer it when option 1 is unavailable; it can be done as a dual-cert setup only if the server supports it (and then the ECDSA chain must be clean too, or ECDSA must be dropped).
3. **Change CA** (a CA whose ECDSA chain is P-384, or a commercial P-384/RSA chain). Install the **full chain** the CA gives you.
4. **Managed hosts:** choose the CA/certificate type in the provider's dashboard or open a support request. Check current docs.

Certificate safety: never delete the existing cert; issue the new one alongside, point the server at the new full chain, config-test, reload (with approval), verify. Respect CA rate limits (use the CA's staging/dry-run first; avoid `--force-renewal` loops).

### 6. Urgency (compute it, don't guess)

The script prints days to the cutoff and whether the leaf expires after it. Use that:

- Cutoff passed or < 30 days, and chain is `P256_CA_FOUND` → **urgent**, say so plainly.
- The rule applies regardless of issue or expiry date: a cert that is valid on paper but chains through a P-256 CA stops working on the date, so "it doesn't expire until later" is not a defence.
- Re-verify the date at `references/chrome-p256-policy.md` (look up the primary source) before quoting it. Never state a deadline you have not seen on a Chrome/CCADB page.

### 7. Prove it: before and after

After any change, re-run `scripts/pq_check.py` on **every** affected hostname, and for round-robin or multi-node setups on **each** node (`--connect <ip>`), because one stale node makes the result flaky. CDNs may need cache/propagation time; if the edge still shows the old result, say it may be propagating and re-check rather than declare success or failure.

Report with this table plus one line of remaining actions:

| host | check | before | after |
|---|---|---|---|
| example.com | hybrid ML-KEM | PQ_OFF | PQ_ON |
| example.com | CA keys on the path | P-256 CA (`WE1`) | P-384 / RSA only |
| example.com | leaf expires | 2027-01-26 | 2027-03-05 |

Leave anything you could not change or could not test **explicitly listed**, e.g. "dashboard setting you must toggle", "reload awaiting your approval", "origin not publicly reachable, not tested".

## Safety rules (always)

- Read-only until the user's intent is a fix. "Is my site safe?" never edits anything.
- Never print or paste private keys; never put them in a repo or a report.
- Back up every file before editing; test the config before reloading; **ask before reloading or restarting production**.
- Never delete an existing certificate or remove classical fallback groups.
- Only probe hosts the user named or that are demonstrably theirs. The probe is a single ordinary handshake attempt (two ClientHellos plus a few `s_client` connections), not a scan.
- If a tool or doc contradicts this file, trust the verified primary source and tell the user.
