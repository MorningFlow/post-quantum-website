# Chrome Root Program: P-256 CA key change

**Primary source:** CCADB public list, post by "Chrome Root Program",
<https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o>
(page timestamp Dec 4, 2026; some secondary coverage dates it Dec 3, which is likely a timezone difference).

**Last verified:** 2026-12-07, by reading the post body. The tail of the page (replies/footer) was not read.
**Policies change. Before you quote a date or scope to a user, re-read the primary source.** If you cannot reach it, say "as announced on the CCADB list in December 2026, please confirm" rather than stating it as current fact.

## What the post says (paraphrased)

| Topic | Content |
|---|---|
| **Effective** | From 00:00:00 UTC on **2027-03-15**, Chrome plans to block TLS server certificates whose chain to a Chrome Root Store root contains a CA certificate with an **ECDSA P-256** key. Expected in Chrome **164** and later. |
| **Scope** | Any CA certificate in the chain: roots, subordinate CAs and **cross-certificates**. |
| **Issue/expiry date** | Applies regardless of when the certificate was issued or when it expires. A certificate valid on paper stops working on the date. |
| **Leaf keys** | A P-256 **leaf** is not affected at this time. Other key types and sizes are not restricted for now. Chrome says it may later restrict subscriber certificates, and "strongly encourages" moving server keys off P-256. |
| **Size of the problem** | As of 2026-12-02, about 330 subordinate CA certificates and 3 roots in the Chrome Root Store had P-256 keys, across 8 CA owners, covering roughly a quarter of unexpired Chrome-trusted TLS certificates. Over 99% of those certificates were due to expire before the date. |
| **CA guidance** | Stop issuing from P-256 CAs; use P-384, or RSA with a modulus of at least 3072 bits; make compliant chains the default (including ACME). A 90-day certificate issued from a P-256 CA on or after 2026-12-15 would still be valid on 2027-03-15 and would stop working before it expires. |
| **Site operator guidance** | Check whether any certificate in your chain has a P-256 CA key; if so, work with your CA or host to install a replacement before 2027-03-15. Also adopt hybrid ML-KEM key agreement (X25519MLKEM768). |
| **CT** | Certificate Transparency requirements unchanged; replacement certificates must still comply. |
| **Longer term** | Chrome's plan for quantum-resistant HTTPS is Merkle Tree Certificates (MTCs). Private PKIs can use ML-DSA today if needed. |

## Interpretation notes (not stated in the post)

- The rule is phrased in terms of chains to **Chrome Root Store** roots. Whether a private/enterprise PKI with its own roots is affected is a reading of the text, not something the post states. Tell the user it is an interpretation and cite the primary source.
- Browsers that are not Chrome (and Chromium-based ones that use their own policy) may differ. Other root programs are separate decisions.
- A server that sends several possible paths (cross-signs, ECDSA vs RSA certificates) can end up on different paths depending on the client. `scripts/pq_check.py` shows the served path and the resolved root per key family; a clean RSA path does not rescue a P-256 CA on the ECDSA path that Chrome will normally negotiate.

## Why the checker looks at RSA chains too

Because the rule is about CA keys and RSA CAs are not restricted for now, switching a leaf from ECDSA to RSA is a legitimate, often quick mitigation when a CA's ECDSA chain uses P-256 intermediates. It is a trade-off (larger handshake, more CPU), not a free lunch.
