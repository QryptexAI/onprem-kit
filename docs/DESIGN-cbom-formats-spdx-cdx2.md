# CBOM formats: SPDX 3.0 and CycloneDX 2.0

**Status:** DESIGN, 2026-12-07. Not built. Roadmap **Q1 2027**, all three products
(Satish, 2026-12-07: "SPDX as a roadmap item, the design doc for Q1 2027, and
CycloneDX 2.0 as a Q1 item").

## Today (verified 2026-12-07)

- **One format everywhere: CycloneDX 1.6.**
  - The shared types are in `pqc/cbom.go` (`BOM`, `Component`, `CryptoProperties`). There is no CycloneDX library.
  - Each product validates its output against the official schema in its tests (`cdxschema`, which embeds
    `bom-1.6.schema.json`).
- **Who writes a CBOM:**
  - PKI: `internal/cbom`, `GET /api/v1/cbom`.
  - QryptoScan: `internal/cbom`, `GET /api/v1/cbom`.
  - CAMP writes the estate CBOM (`GET /api/v1/cbom`), merging feeds from the other two (`cbom/feed.go`, `merge.go`) and
    air-gap bundles.
- **Who reads one:**
  - CAMP reads feeds and bundles.
  - CAMP vendor attestations: `ParseVendorDocument` refuses `bomFormat: "SPDX"`.
  - QryptoScan reads CycloneDX SBOMs found in a repository (`bom.json`, `*.cdx.json`) to find crypto libraries.
    It does not read SPDX, on purpose (`scan-worker/internal/deps/sbom.go`).

## The standards (checked 2026-12-07)

- **SPDX 3.0.1 has no way to describe cryptography.**
  - Its profiles are Core, Software, Security, Licensing, Dataset, AI, Build, Lite and Extension. None has a class
    or property for an algorithm, a key, a certificate or a protocol. Security covers vulnerabilities and VEX.
  - Extension has `CdxPropertiesExtension`, a list of CycloneDX-style name/value properties that can hang on any
    element.
  - Serialisation is JSON-LD with `@context` `https://spdx.org/rdf/3.0.1/spdx-context.jsonld`. A document holds at
    most one `SpdxDocument`, and is validated against `spdx-json-schema.json` plus the OWL/SHACL model.
- **SPDX 3.1** is at RC1. It adds Hardware, Service, SupplyChain, Operations and FunctionalSafety profiles. Its
  index shows no cryptography profile (not every class page was read).
- **CycloneDX 2.0 is announced, not released.** It is expected around the end of 2026, with Ecma ratification after.
  The latest release is 1.7.x. Its crypto work is about PQC migration tracking per asset. The final schema is not
  out, so nothing here can be built against it yet.

## Design

### 1. CycloneDX stays the CBOM. SPDX is an export, labelled lossy.

An SPDX "CBOM" can only carry the cryptography as untyped properties that no SPDX
tool understands. So it is offered as an **export for customers whose compliance
pipeline accepts only SPDX**, never as the format CAMP merges from.

| CBOM content | SPDX 3.0.1 | |
|---|---|---|
| Crypto library (has a purl) | `software_Package` with `software_packageUrl` | Lossless |
| Certificate | `software_File` (`software_fileKind` file), SHA-256 fingerprint in `verifiedUsing` | Subject, issuer and validity go to properties |
| Algorithm, key, protocol, cipher suite | No class. Each becomes a `CdxPropertiesExtension` on the element that uses it (`cdx:crypto:primitive`, `…:parameterSetIdentifier`, `…:nistQuantumSecurityLevel`) | **Lossy** |
| Where it was seen (occurrences, endpoint, file and line) | `Relationship` (`contains`, `usesTool` …) between elements; file and line as properties | Partly |
| Readiness / policy verdicts | Properties | Lossy |

- Every SPDX export says so in `SpdxDocument.comment`, and the download button says **SPDX 3.0 (lossy)**, with a
  sentence on what is lost.
- Written by one shared writer in onprem-kit (`spdx/` next to `pqc/`), from the same `pqc.BOM` the CycloneDX output
  comes from, so the three products cannot drift. The tests validate it against the SPDX 3.0.1 JSON schema, as
  `cdxschema` does today.
- API: `GET /api/v1/cbom?format=spdx3` in all three; the default stays CycloneDX.

### 2. QryptoScan reads SPDX SBOMs

This is the part with the most value. Many teams' SBOMs are SPDX: GitHub's dependency-graph export is SPDX 2.3
JSON. QryptoScan finds crypto libraries in an SBOM the way it already does for CycloneDX:

- **Files:** `*.spdx.json` and `*.spdx3.json`, recognised by content (`spdxVersion` for 2.3, an SPDX `@context`
  for 3.x), not by name alone.
- **Packages:**
  - 2.3: `externalRefs` of type `purl`.
  - 3.x: `software_packageUrl`.
  - As today, a package with no purl is skipped.
- **Direct versus transitive:**
  - 2.3: `DEPENDS_ON` relationships from the document's described package.
  - 3.x: `dependsOn` relationships.
  - A direct dependency becomes a finding and a transitive one becomes inventory, as for CycloneDX.

### 3. CycloneDX 1.7 now, 2.0 when ratified

- **1.7:** bump `pqc` and `cdxschema` to 1.7. The products emit 1.7.
- **CAMP keeps reading 1.6.** An estate mixes install versions, and air-gap bundles from older installs stay 1.6
  for a while.
- **2.0:** sized and built once the schema is final. It is the same move as 1.7: kit types, schema, emitters, then
  CAMP reading 1.6, 1.7 and 2.0. Its migration-tracking fields map to CAMP's migration plan, the natural source of
  "owner, target date, status".
- One version is emitted at a time, so there is no per-request choice of CycloneDX version.

## Phases (Q1 2027)

| Phase | What | Where | Size |
|---|---|---|---|
| S0 | Read the SPDX 3.0.1 class pages used above and confirm the mapping; settle property names | kit | ½ d |
| S1 | `spdx` writer from `pqc.BOM`, schema-validated in tests | onprem-kit | 1½ d |
| S2 | `?format=spdx3` plus a download choice in PKI, CAMP and QryptoScan; guides | all three | 1 d |
| S3 | QryptoScan reads SPDX 2.3 and 3.x SBOMs (purls, direct versus transitive) | QryptoScan | 1½ d |
| C1 | CycloneDX 1.7 in the kit; emitters on 1.7; CAMP accepts 1.6 and 1.7 | all | 1 d |
| C2 | CycloneDX 2.0, after ratification | all | sized then |

## Questions for Satish

1. SPDX is an **export only**, labelled lossy; CycloneDX stays the format CAMP merges. Recommended: yes.
2. QryptoScan reads **both SPDX 2.3 and 3.x** SBOMs (GitHub exports 2.3). Recommended: yes.
3. CAMP does not accept SPDX uploads or attestations in Q1. Recommended: yes. Revisit if a customer's vendors send
   only SPDX.
4. Move to **CycloneDX 1.7 now** rather than wait for 2.0. Recommended: yes. 2.0 is not final, and 1.7 is the
   step it will build on.

## Decided (Satish, 2026-12-10): yes to all four recommendations

## As built

### S0 + S1: the SPDX writer (2026-12-10)

- `spdx.Write(pqc.BOM, Options)` in onprem-kit; `spdxschema.Validate` (tests only) with the official
  3.0.1 JSON Schema, unmodified. Its one pattern Go cannot compile (`^(?!_:).+:.+`, a non-blank-node
  IRI) is matched in code.
- **S0 changed the mapping in one place.** The design put algorithms, keys and protocols as properties
  "on the element that uses it". The CBOMs mostly have no such element (QryptoScan's algorithm
  components stand alone, with only file locations), so each asset is its own `software_Package` with
  `software_primaryPurpose: other` and a comment naming its asset type. Every CycloneDX field, and
  every occurrence (`location:line (context)`), is a `cdx:…` property on it.
- Library → `software_Package` (purpose library, version). Certificate → `software_File`,
  `contentType: application/pkix-cert`, SHA-256 fingerprint as `verifiedUsing`, expiry as
  `validUntilTime`. Vulnerability → `security_Vulnerability` (CVE external identifier) and a
  `hasAssociatedVulnerability` relationship from the affected package.
- One root package (the subject: an estate, a tenant) `contains` every asset; the `software_Sbom` is
  typed `analyzed`. The SpdxDocument's `comment` is the lossy notice (`spdx.LossyNotice`).
- spdxIds: `https://qryptex.ai/spdx/<16 hex of the BOM's hash>/<kind>/<bom-ref>`, unique per document.

### C1: CycloneDX 1.7 (2026-12-10)

- CycloneDX 2.0 re-checked 2026-12-10: still not released (spec repo latest 1.7.2, Sep 2026).
- `pqc` writes `specVersion` 1.7. The kit's documents needed no other change: the same output is valid
  against both the 1.6.1 and the 1.7.2 schema.
- `cdxschema` holds both versions (each compiled alone: the tags ship different `spdx.schema.json`
  under one `$id`) and validates a document against the version it declares; `ValidateAs` forces one.

### S3: QryptoScan reads SPDX SBOMs (2026-12-10)

- qryptoScan 6c46e74 (release/v0.9.59): `*.spdx.json`, `*.spdx3.json`, told apart by content; 2.3
  (documentDescribes/DESCRIBES, purl externalRefs, DEPENDS_ON/DEPENDENCY_OF) and 3.x (software_Sbom
  rootElement, software_packageUrl or a packageUrl externalIdentifier, dependsOn). One graph for all
  three formats.

### S2 + C1 in the products (2026-12-10)

- **QryptoScan** (release/v0.9.59, 3f48b08): `GET /api/v1/cbom?format=spdx3`;
  Readiness has **SPDX 3.0 (lossy)** beside Download CBOM. The CBOM is 1.7. Every CBOM
  the unit tests build is validated as CycloneDX and, exported, as SPDX 3.0.1.
- **CAMP** (release/v0.10.10, 6613aef): the same on `GET /api/v1/cbom` and
  Compliance. Feed intake takes specVersion **1.6 or 1.7**, so installs not yet
  upgraded keep reporting; other versions and SPDX are still refused (live test).
  The central CBOM is 1.7.
- **PKI**: not yet. It takes the kit as a published module (v0.9.2), so it needs a kit
  release with `spdx` first. Until then PKI writes 1.6, which CAMP accepts.
- `cdxschema.SchemaTag` kept (newest tag, "1.7.2"): PKI's and CAMP's gates log it.

### CycloneDX 2.0 re-checked (2026-12-10)

No beta or pre-release: the specification repository's newest release and tag is
1.7.2 (2026-09-17). 2.0 exists only as the `2.0-dev` working branch, with draft
schemas under `schema/2.0/`, last changed 2026-12-09. Nothing to move to yet; check
again when a 2.0 tag or pre-release appears.
