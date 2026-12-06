# post-quantum-website

[![CI](https://github.com/MorningFlow/post-quantum-website/actions/workflows/ci.yml/badge.svg)](https://github.com/MorningFlow/post-quantum-website/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab.svg)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)

**A [Claude](https://claude.com/claude-code) skill that audits and fixes a website's post-quantum TLS readiness, adapting to wherever your TLS actually terminates.**

It answers two separate questions and never lets one answer stand in for the other:

| | Check | Why it matters |
|---|---|---|
| **A. Key exchange** | Does the server select the hybrid **X25519MLKEM768** group (ML-KEM)? | Protects today's traffic from "record now, decrypt later" attacks. |
| **B. Certificate chain** | Does any **CA** certificate on the path to the root use a **P-256** key? | The Chrome Root Program announced it will stop trusting such chains from **2027-03-15** ([details](references/chrome-p256-policy.md)). |

Point it at a domain and it works out what you have (managed CDN, nginx, Apache, Caddy, HAProxy, Node, Kubernetes ingress, config in a repo), reports honestly, and, if you ask for a fix, applies the right one for *that* setup and proves it with a before/after run.

## What makes it different

- **Works with any local OpenSSL.** The key-exchange check hand-builds a TLS 1.3 ClientHello that offers the hybrid group and reads which group the server selects. An old local OpenSSL can never be mistaken for "the server doesn't support it" (the usual failure of `openssl s_client -groups X25519MLKEM768` on OpenSSL < 3.5).
- **Checks the chain that matters.** Reports the chain the server sends *and* the path to a root, and forces both an ECDSA-only and an RSA-only handshake, because dual-certificate servers present different chains. Unresolvable roots are reported as **unknown**, never as a pass.
- **Adapts to the situation.** Audit-only requests change nothing. Managed edges get dashboard guidance instead of invented config. Repos get edited as code. Servers get a version-aware fix (see below).
- **Honest about uncertainty.** Every statement about policy is tied to a primary source with a verified-on date. Snippets are labelled *verified* or *check*. Things that could not be tested are listed, not glossed over.

## Install

**Claude Code** (personal skills directory):

```bash
git clone https://github.com/MorningFlow/post-quantum-website ~/.claude/skills/post-quantum-website
```

On Windows PowerShell:

```powershell
git clone https://github.com/MorningFlow/post-quantum-website "$env:USERPROFILE\.claude\skills\post-quantum-website"
```

Or per project: clone into `<project>/.claude/skills/post-quantum-website`.

Requirements: Python 3.11+ (standard library only) and, for the chain half, an `openssl` CLI (1.1.1 or newer). No packages to install.

## Use it

Just ask, in plain language:

> *Is example.com quantum safe, and ready for the Chrome P-256 change?*
>
> *Enable post-quantum key exchange on my nginx server and fix my certificate chain.*
>
> *Check www.example.com and api.example.com, then tell me what my host needs to change.*

Claude runs the checks, classifies each hostname, and chooses a lane:

| Lane | When | What happens |
|---|---|---|
| **Audit** | "is my site…", "check…" | Read-only report. Nothing is changed. |
| **Managed edge** | CDN / PaaS / load balancer terminates TLS | Findings plus the provider's *current* setting to change (looked up, not guessed). |
| **Shell on server** | You can run commands on the terminator | Version-aware fix, backup, config test, reload **after your approval**. |
| **Config in a repo** | nginx conf, compose, Helm, Terraform in the open folder | Edits the repo and shows the diff; rollout is your pipeline. |
| **Handoff** | You don't control the server | A short, accurate request the owner can act on. |

### Version-aware fixes

The fix depends on the TLS library the process actually runs with:

| Situation | Fix |
|---|---|
| OpenSSL ≥ 3.5, group list not restricted | Usually already on; find what restricts it. |
| OpenSSL ≥ 3.5, explicit group list | An explicit list *replaces* the defaults. Remove it or put `X25519MLKEM768` first, keep classical fallbacks. |
| OpenSSL < 3.5 | Adding the hybrid name can stop the server starting. Upgrade the library or image instead. |

Certificate chains come from the CA, not the server config. Changing the leaf key *curve* does nothing for this rule; picking a different chain or CA (or an RSA leaf, where that's acceptable) does. Details in [`references/fixes-by-platform.md`](references/fixes-by-platform.md).

## The checker on its own

The script is usable without Claude:

```bash
python scripts/pq_check.py example.com www.example.com
python scripts/pq_check.py example.com --json
python scripts/pq_check.py example.com --connect 203.0.113.10   # test one node, correct SNI
```

Exit codes: `0` all checks pass, `1` at least one finding, `2` could not test. Sample output (observed from one network on 2026-12-06, for illustration only; your results may differ by region and over time):

```text
== letsencrypt.org:443
  hybrid ML-KEM   [PASS] server selected X25519MLKEM768 on the first flight
  cert chain      [PASS] no P-256 CA key on the path to the root
        leaf EC P-256  CN=letsencrypt.org   expires 2027-03-05
        CA   EC P-384  CN=YE2,O=Let's Encrypt,C=US   expires 2028-09-02
        ...

== cloudflare.com:443
  hybrid ML-KEM   [PASS] server selected X25519MLKEM768 on the first flight
  cert chain      [FAIL] P-256 CA key on the path: Chrome will distrust this chain from 2027-03-15 (verify the date)
        CA   EC P-256  CN=WE1,O=Google Trust Services,C=US   <== P-256 CA
```

Full output: [`examples/sample-report.txt`](examples/sample-report.txt). Note how the two checks are independent: that last host has the hybrid group on and a P-256 CA in its ECDSA chain.

### How the key-exchange probe works

It sends a Chrome-like TLS 1.3 ClientHello: `X25519MLKEM768` listed first with a well-formed ML-KEM-768 encapsulation key plus an X25519 share (and a second plain X25519 share, as browsers do), alongside classical groups, and parses the server's reply:

| Reply | Meaning |
|---|---|
| ServerHello selecting `0x11EC` | Hybrid on |
| ServerHello selecting X25519 although the hybrid was offered first | Hybrid off (what a Chrome user would get) |
| HelloRetryRequest asking for X25519 | Server doesn't select the hybrid |
| Fatal alert | Doesn't support it or TLS 1.3 (`protocol_version`) |
| Connection error | **Could not test**, reported as such, not as a failure |

No handshake is completed and no application data is sent. A second classical-only hello confirms the server is otherwise reachable.

## Safety

- Read-only unless you ask for a change. "Is my site safe?" never edits anything.
- Private keys are never printed or stored. Files are backed up before editing, config is tested before reload, and production reloads wait for your approval.
- Existing certificates are never deleted; classical fallback groups are never removed.
- Only probe hosts you own or are authorised to test. The tool makes a handful of ordinary handshakes per host; it is not a scanner.

## Limitations

- The probe tests what a *client like this* is offered; middleboxes, geo/region routing, and per-client behaviour can differ. For multi-node setups test each node with `--connect`.
- Chain results use your machine's trust store as a proxy for Chrome's Root Store. Rare differences are possible; unresolved roots are flagged as unknown.
- Whether private/enterprise PKI is covered by the Chrome change is an interpretation of the announcement, not something it states.
- Per-platform snippets marked *check* in the references were written from upstream documentation and are not executed by this repo's tests; the after-check is the proof.

## Repository layout

```text
SKILL.md                         the skill: how Claude detects, classifies and fixes
scripts/pq_check.py              dependency-free checker (also a standalone CLI)
references/chrome-p256-policy.md primary-source summary, verified date, interpretation notes
references/fixes-by-platform.md  per-server fixes with verified/check status
tests/test_pq_check.py           offline unit and fake-server tests
examples/sample-report.txt       real output of the checker
```

## Development

```bash
python -m unittest discover -s tests -v    # offline, no network
```

CI runs the tests on Python 3.11, 3.12 and 3.13 and validates the `SKILL.md` front matter and its file references. Contributions that correct a platform snippet should say how it was verified.

## License

[MIT](LICENSE)
