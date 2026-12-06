# Fixes by platform

Patterns for the hybrid key-exchange fix (problem A) and notes for the chain fix (problem B).
**These are starting points, not guarantees.** The proof is always `scripts/pq_check.py` after the change.

Status legend: **verified** = behaviour confirmed from upstream documentation or discussion while writing this skill (see links);
**check** = pattern from upstream docs/knowledge that was *not* executed here: confirm the directive name against the installed version's documentation and then with the after-check.

Universal rules: back up the file, run the config test, ask before reload/restart, keep classical fallback groups after the hybrid.

---

## nginx: verified (behaviour), check (exact syntax per version)

Find the **runtime** OpenSSL: `nginx -V 2>&1 | grep -i openssl` (built-with vs running-with can differ; also `ldd $(command -v nginx) | grep -i ssl`).

| Runtime OpenSSL | Do this |
|---|---|
| ≥ 3.5, `ssl_ecdh_curve` **not set** | Nothing: the library default already includes the hybrid. If the check says `PQ_OFF`, something else is restricting it (stale worker, proxy in front, `ssl_conf_command Groups`, a system crypto policy). |
| ≥ 3.5, `ssl_ecdh_curve` **set** | An explicit list replaces the defaults. Remove it, or use `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;` (hybrid first, classical after). |
| < 3.5 | **Do not add the hybrid name.** nginx can refuse to start (`SSL_CTX_set1_curves_list ... failed`). Upgrade OpenSSL/nginx package or base image first. |

```bash
sudo cp /etc/nginx/nginx.conf{,.bak.$(date +%F)}   # and any included conf you edit
sudo nginx -t                                       # must pass
sudo systemctl reload nginx                         # only after the user approves
```

Sources: [F5 NGINX PQC post](https://blog.nginx.org/blog/pqc-nginx), [NGINX docs: enable PQC](https://docs.nginx.com/nginxaas/aws/quickstart/pqc/), [OpenSSL group-list semantics](https://docs.openssl.org/3.6/man3/SSL_CTX_set1_curves).

## Apache httpd (mod_ssl): check

Needs mod_ssl linked to OpenSSL ≥ 3.5. Look for an existing `SSLOpenSSLConfCmd Curves|Groups ...` line. If absent and the library is ≥ 3.5, the default may already include the hybrid. To set explicitly:

```apache
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1
```

`apachectl configtest`, reload after approval. (`Curves` is the older spelling of the same option; use whichever the installed version documents.)

## Caddy: check

Caddy built with Go ≥ 1.24 offers `X25519MLKEM768` by default in Go's `crypto/tls`. Check `caddy version` / `caddy build-info` for the Go version; upgrade an older build. If a `tls { curves ... }` option is set, make sure `x25519mlkem768` is included or remove the line (see the Caddy `tls` directive docs for the exact spelling in your version).

## HAProxy: check

Needs OpenSSL ≥ 3.5 (or AWS-LC). In `global`: `ssl-default-bind-curves X25519MLKEM768:X25519:P-256:P-384`. Validate with `haproxy -c -f /etc/haproxy/haproxy.cfg`; a binary linked to an older library will reject the name, which is a version problem, not a syntax one.

## Node.js (https/tls): check

`node -p process.versions.openssl` must be ≥ 3.5 for the library to know the group. Then `ecdhCurve: 'X25519MLKEM768:X25519:P-256:P-384'` in `https.createServer` / `tls.createServer` options, or remove a restrictive `ecdhCurve`. If the version is lower, upgrade Node (a newer major may bundle a newer OpenSSL) rather than patching options.

## Go services: check

Go ≥ 1.24 enables `X25519MLKEM768` in `crypto/tls` by default. If `tls.Config.CurvePreferences` is set to a classical-only list, that disables it; remove it or include `tls.X25519MLKEM768` first. Rebuild with a current Go toolchain.

## Kubernetes ingress / service mesh / Envoy / Traefik: check

The terminator is the ingress controller or gateway, not the app pod. Find its image/version and TLS library, then follow the matching lane above for its config (nginx-ingress → nginx notes; Traefik → Go notes; Envoy → BoringSSL, check the project's current release notes for the hybrid group and any `ecdh_curves` setting). Change via the Helm values / manifests in the repo, not by exec-ing into pods.

## Windows IIS / Schannel, and cloud load balancers (AWS, Azure, GCP): look up current docs

Support and the setting names (security policies, TLS cipher/group policy) change between releases. Do not guess: find the vendor's current post-quantum/ML-KEM documentation, quote the exact setting, and verify with the after-check. If the vendor does not offer it yet, say so and recommend fronting with a tier that does (with a note that it adds a hop).

---

## Certificate chain notes (problem B)

- Leaf key curve is **irrelevant** to the Chrome P-256 CA rule. Only CA keys on the path matter.
- The chain you get is decided by the CA (and for some CAs by the leaf **key type**: ECDSA leaf → their ECDSA intermediates, RSA leaf → their RSA ones). The check's `ecdsa-only` and `rsa-only` rows show each family's chain *before* you re-issue.
- Re-issuing from the same CA with the same settings returns the same chain. Auto-renewal does not fix it.
- ACME clients: look in the client's docs for a preferred/alternate chain option (certbot: `--preferred-chain` matches by issuer name; acme.sh, lego, cert-manager, Caddy have their own equivalents) and for key-type selection. Test against the CA's **staging** environment first and mind rate limits.
- After install, serve the **full chain** (leaf + intermediates), never the leaf alone; the check flags `INCOMPLETE`.
- Never remove the old certificate until the new chain is verified live on every node.
