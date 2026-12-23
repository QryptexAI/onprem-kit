# onprem-kit

Shared logic for PKI, CAMP and QryptoScan — the parts that must mean the
same thing in every product.

A sibling repo, like `portal-kit`. Clone it BESIDE the product repos:

    ~/Documents/ClaudeProjects/
      PKI/  camp/  qryptoscan/  portal-kit/  onprem-kit/

Products reach it with a `replace` in each service's `go.mod`, the same
arrangement already used for PKI's `pkg/auth` and `pkg/nodelock`.

## Packages

- **`backupdest`** — where a backup is written, and the credential handling that
  goes with it. `Redacted()` MASKS rather than removes, which is right for a log
  line and wrong for anything a form round-trips; see the products' own notes.
- **`aiclient`** — reaches the language model behind the advisory AI features
  (QryptoScan's fix suggestions, CAMP's AI analytics): Anthropic, OpenAI or Gemini
  with the customer's own key, or their own OpenAI-compatible server (Ollama,
  vLLM). Reports token use, enforces a JSON reply when asked, and refuses or
  reports input a self-hosted server would silently cut. Prompts and what may be
  sent stay with each product.
- **`serviceurl`** — the configured public URL, and the port arithmetic around it.
- **`hostmatch`** — the hostname questions: does this licence name the address we
  are served on, and does this certificate cover it (RFC 6125, wildcards
  included).
- **`servicecert`** — validates the TLS certificate and key an administrator
  uploads, before anything is written. Turning on TLS recreates the stack, so a
  certificate that turns out to be expired, mismatched or for another hostname
  is otherwise discovered when the gateway will not start — with the product off
  the network and the person who pressed the button unable to reach the screen
  they pressed it on.
- **`authflow`** — how a person recovers, changes and protects their password:
  the emailed reset link, the "password changed" email, the in-portal change,
  an administrator's emailed temporary password with its forced change, and
  authenticator-app MFA. One HTTP contract (`Handlers.Mount`) that the
  portal-kit account screens call, so the flows are the same code in every
  product; the product supplies only how to reach its Keycloak realm, where
  reset tokens live, how mail is sent and who the caller is. Its integration
  tests run against a real Keycloak (see `keycloak_integration_test.go`).
- **`pqc`** — the vocabulary CAMP and QryptoScan must share to produce ONE
  CBOM rather than two: the risk enum, CycloneDX's cryptoFunctions, the
  Appendix A §2 table, and — the actual point — `BOMRef`, the identity function
  both products call and neither implements. Types duplicate harmlessly;
  identity does not.
- **`cbomfeed`** — the client PKI and QryptoScan use to enrol with CAMP and push
  their CBOM to it.
- **`qxbundle`** — air-gapped transfer to a central CAMP: a `.qxbundle` file signed
  by the isolated install (ML-DSA-65) and encrypted to the central CAMP (HPKE,
  ML-KEM-768 + X25519), with the enrolment files both ways and replay refusal.
  Needs Go 1.27 (`crypto/mldsa`, `crypto/hpke`).
- **`packseal`** — seals files (CAMP's signed packs) so only one installation
  opens them: encrypted to the public key of its service TLS certificate (HPKE
  DHKEM P-256/384/521, or RSA-OAEP ≥ 2048 wrapping AES-256-GCM), opened with its
  TLS private key or the one before it. Encrypts only; the files inside stay
  signed and must still be verified. Ed25519 and ML-DSA keys cannot receive.
- **`pqcreport`** — the CBOM PDF report all three products render.
- **`cdxsign`** — signs and verifies a CycloneDX document with an enveloped JSF
  signature over its RFC 8785 canonical form, carrying the signer's certificate
  path. ECDSA, RSA (PS256) and Ed25519; other keys are refused, not invented a name.
- **`cbompolicy`** — the crypto policy model the three products share: dated rules
  (deny an algorithm or risk class, a minimum key size, a maximum certificate
  lifetime) as table rows, and `Evaluate` over a CBOM. Subjects resolve through
  `pqc`, so "RSA" or "QUANTUM_BROKEN" means the same in every product.
- **`cdxschema`** — the official CycloneDX 1.6 and 1.7 JSON Schemas (tags 1.6.1 and
  1.7.2) and `Validate`, which checks a document against the version it declares.
  **Tests only**: each product validates the CBOM it exports; nothing at runtime
  depends on it. `pqc` writes 1.7; CAMP still reads 1.6 from older installs.
- **`spdx`** — the CBOM as an SPDX 3.0.1 JSON-LD document, written from the same
  `pqc.BOM`. **Lossy, and labelled so**: SPDX has no classes for cryptography, so
  the CycloneDX detail travels as `extension_CdxPropertiesExtension` properties.
  An export for SPDX-only pipelines, never a format a product reads back.
- **`spdxschema`** — the official SPDX 3.0.1 JSON Schema and `Validate`. Tests only.

`licence` and `trial` were documented here for some time and are not in this
repository. The list above is what is actually present.

## Why this exists

The three products carried three near-identical copies of licence verification.
They mostly agreed, with one exception that mattered: every licence carries a
`url` claim naming the host it was issued for, and **not one product read it**.

What stays per-product is what must: each has its own vendor signing key, so a
CAMP licence cannot verify against PKI's key. Product confusion is impossible
rather than merely checked for.
