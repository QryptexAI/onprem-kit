// Package spdx writes a CBOM as an SPDX 3.0.1 document (JSON-LD), for customers
// whose compliance pipeline accepts only SPDX.
//
// IT IS LOSSY, AND SAYS SO. SPDX 3.0.1 has no class or property for an
// algorithm, a key, a certificate's crypto or a protocol. What maps maps:
//
//	library component        software_Package, purpose library, with its version
//	certificate              software_File (application/pkix-cert), SHA-256
//	                         fingerprint as its hash, expiry as validUntilTime
//	algorithm, key, protocol software_Package, purpose other ("cryptographic
//	                         asset"), since SPDX has nothing closer
//	vulnerability            security_Vulnerability + hasAssociatedVulnerability
//
// Everything else — primitive, parameter set, quantum security level, validity,
// key state, cipher suites, where each asset was seen, readiness verdicts —
// travels as CycloneDX-style name/value pairs (extension_CdxPropertiesExtension),
// which no SPDX tool understands. The document's comment says this, and CycloneDX
// stays the CBOM every product merges and reads.
//
// It is written from the same pqc.BOM the CycloneDX output comes from, here and
// nowhere else, so the three products cannot drift apart.
package spdx

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"

	"strconv"
	"strings"
	"time"

	"github.com/QryptexAI/onprem-kit/pqc"
)

// Context is the SPDX 3.0.1 JSON-LD context.
const (
	Context     = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
	SpecVersion = "3.0.1"
	// LossyNotice is the document's comment, and what a download offering this
	// format should say in a sentence.
	LossyNotice = "SPDX 3.0.1 export of a CycloneDX CBOM. LOSSY: SPDX has no classes for cryptographic " +
		"algorithms, keys, certificates' cryptography or protocols, so those details are carried as " +
		"CycloneDX-style properties (extension_CdxPropertiesExtension) that SPDX tools do not interpret. " +
		"Use the CycloneDX CBOM for analysis."
)

// Options name the document.
type Options struct {
	// Subject is what the CBOM describes: an organisation's estate, a PKI tenant,
	// a set of repositories. It becomes the SBOM's root package.
	Subject string
	// Creator is the organisation that made the document ("QryptexAI").
	Creator string
	// Namespace is the base of every spdxId, e.g. "https://qryptex.ai/spdx/". A
	// unique document id is appended, so two exports never share ids.
	Namespace string
}

const creationInfo = "_:creationinfo"

type obj = map[string]any

// Write returns b as one SPDX 3.0.1 JSON-LD document.
func Write(b pqc.BOM, o Options) ([]byte, error) {
	if o.Namespace == "" {
		o.Namespace = "https://qryptex.ai/spdx/"
	}
	if o.Creator == "" {
		o.Creator = "QryptexAI"
	}
	if o.Subject == "" {
		o.Subject = "Cryptographic inventory"
	}
	created := b.Metadata.Timestamp.UTC()
	if created.IsZero() {
		created = time.Now().UTC()
	}
	// The document id: stable for one BOM, different for any other.
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append(raw, o.Subject...))
	base := strings.TrimRight(o.Namespace, "/") + "/" + hex.EncodeToString(sum[:8]) + "/"
	id := func(kind, ref string) string { return base + kind + "/" + url.PathEscape(ref) }

	agent, docID, sbomID, subjectID := id("agent", o.Creator), id("document", "cbom"), id("sbom", "cbom"), id("subject", o.Subject)
	graph := []obj{{
		"type": "CreationInfo", "@id": creationInfo, "specVersion": SpecVersion,
		"created": created.Format(time.RFC3339), "createdBy": []string{agent},
	}, {
		"type": "Organization", "spdxId": agent, "creationInfo": creationInfo, "name": o.Creator,
	}}
	ci := graph[0]
	var tools []string
	for _, t := range b.Metadata.Tools {
		tid := id("tool", t.Name+"@"+t.Version)
		tools = append(tools, tid)
		graph = append(graph, obj{"type": "Tool", "spdxId": tid, "creationInfo": creationInfo,
			"name": strings.TrimSpace(t.Vendor + " " + t.Name + " " + t.Version)})
	}
	if len(tools) > 0 {
		ci["createdUsing"] = tools
	}

	subject := obj{"type": "software_Package", "spdxId": subjectID, "creationInfo": creationInfo,
		"name": o.Subject, "software_primaryPurpose": "other"}
	elements := []string{subjectID}
	var assets []obj
	refToID := map[string]string{}
	for _, c := range b.Components {
		el := component(c, id)
		refToID[c.BOMRef] = el["spdxId"].(string)
		elements = append(elements, el["spdxId"].(string))
		assets = append(assets, el)
	}
	var rels, vulns []obj
	if len(assets) > 0 {
		var to []string
		for _, a := range assets {
			to = append(to, a["spdxId"].(string))
		}
		rels = append(rels, obj{"type": "Relationship", "spdxId": id("relationship", "contains"), "creationInfo": creationInfo,
			"from": subjectID, "relationshipType": "contains", "to": to})
	}
	for _, v := range b.Vulnerabilities {
		vid := id("vulnerability", v.ID)
		el := obj{"type": "security_Vulnerability", "spdxId": vid, "creationInfo": creationInfo, "name": v.ID}
		if v.Description != "" {
			el["description"] = v.Description
		}
		idType := "securityOther"
		if strings.HasPrefix(strings.ToUpper(v.ID), "CVE-") {
			idType = "cve"
		}
		el["externalIdentifier"] = []obj{{"type": "ExternalIdentifier", "externalIdentifierType": idType, "identifier": v.ID}}
		var props []pqc.Property
		for _, r := range v.Ratings {
			if r.Severity != "" {
				props = append(props, pqc.Property{Name: "cdx:vulnerability:severity", Value: r.Severity})
			}
			if r.Score != 0 {
				props = append(props, pqc.Property{Name: "cdx:vulnerability:score:" + r.Method, Value: strconv.FormatFloat(r.Score, 'f', -1, 64)})
			}
		}
		if v.Recommendation != "" {
			props = append(props, pqc.Property{Name: "cdx:vulnerability:recommendation", Value: v.Recommendation})
		}
		addExtension(el, append(props, v.Properties...))
		vulns = append(vulns, el)
		elements = append(elements, vid)
		for i, a := range v.Affects {
			from, ok := refToID[a.Ref]
			if !ok {
				continue
			}
			rid := id("relationship", v.ID+"/"+strconv.Itoa(i))
			rels = append(rels, obj{"type": "Relationship", "spdxId": rid, "creationInfo": creationInfo,
				"from": from, "relationshipType": "hasAssociatedVulnerability", "to": []string{vid}})
			elements = append(elements, rid)
		}
	}
	if len(assets) > 0 {
		elements = append(elements, id("relationship", "contains"))
	}

	sbom := obj{"type": "software_Sbom", "spdxId": sbomID, "creationInfo": creationInfo,
		"rootElement": []string{subjectID}, "element": elements, "software_sbomType": []string{"analyzed"}}
	addExtension(sbom, b.Metadata.Properties)
	doc := obj{"type": "SpdxDocument", "spdxId": docID, "creationInfo": creationInfo,
		"name": o.Subject + " CBOM (SPDX, lossy)", "comment": LossyNotice,
		"profileConformance": []string{"core", "software", "security", "extension"},
		"rootElement":        []string{sbomID}, "element": append([]string{sbomID}, elements...)}

	graph = append(graph, doc, sbom, subject)
	graph = append(graph, assets...)
	graph = append(graph, vulns...)
	graph = append(graph, rels...)
	return json.MarshalIndent(obj{"@context": Context, "@graph": graph}, "", " ")
}

// component maps one CycloneDX component (see the package comment).
func component(c pqc.Component, id func(kind, ref string) string) obj {
	el := obj{"creationInfo": creationInfo, "name": c.Name}
	var props []pqc.Property
	add := func(name, value string) {
		if value != "" {
			props = append(props, pqc.Property{Name: name, Value: value})
		}
	}
	add("cdx:bom-ref", c.BOMRef)
	switch {
	case c.Type == "library" || (c.Type != "cryptographic-asset" && c.CryptoProps == nil):
		el["type"], el["spdxId"] = "software_Package", id("package", c.BOMRef)
		el["software_primaryPurpose"] = "library"
		if c.Version != "" {
			el["software_packageVersion"] = c.Version
		}
	case c.AssetType() == "certificate":
		el["type"], el["spdxId"] = "software_File", id("certificate", c.BOMRef)
		el["contentType"] = "application/pkix-cert"
		if p := c.CryptoProps.CertProps; p != nil && p.NotValidAfter != nil {
			el["validUntilTime"] = stamp(p.NotValidAfter)
		}
		for _, p := range c.Properties {
			if p.Name == "qryptex:fingerprintSHA256" && len(p.Value) == 64 {
				el["verifiedUsing"] = []obj{{"type": "Hash", "algorithm": "sha256", "hashValue": strings.ToLower(p.Value)}}
			}
		}
	default:
		el["type"], el["spdxId"] = "software_Package", id("asset", c.BOMRef)
		el["software_primaryPurpose"] = "other"
		el["comment"] = "Cryptographic asset (" + c.AssetType() + "); its CycloneDX details are in the properties."
	}
	if cp := c.CryptoProps; cp != nil {
		add("cdx:crypto:assetType", cp.AssetType)
		add("cdx:crypto:oid", cp.OID)
		if a := cp.AlgProps; a != nil {
			add("cdx:crypto:algorithm:primitive", a.Primitive)
			add("cdx:crypto:algorithm:parameterSetIdentifier", a.ParameterSetIdentifier)
			if a.NISTQuantumSecurityLevel != 0 || a.Primitive != "" {
				add("cdx:crypto:algorithm:nistQuantumSecurityLevel", strconv.Itoa(a.NISTQuantumSecurityLevel))
			}
			var fs []string
			for _, f := range a.CryptoFunctions {
				fs = append(fs, string(f))
			}
			add("cdx:crypto:algorithm:cryptoFunctions", strings.Join(fs, ","))
		}
		if p := cp.CertProps; p != nil {
			add("cdx:crypto:certificate:subjectName", p.SubjectName)
			add("cdx:crypto:certificate:issuerName", p.IssuerName)
			add("cdx:crypto:certificate:notValidBefore", stamp(p.NotValidBefore))
			add("cdx:crypto:certificate:notValidAfter", stamp(p.NotValidAfter))
			add("cdx:crypto:certificate:signatureAlgorithmRef", p.SignatureAlgorithmRef)
			add("cdx:crypto:certificate:subjectPublicKeyRef", p.SubjectPublicKeyRef)
			add("cdx:crypto:certificate:certificateFormat", p.CertificateFormat)
		}
		if m := cp.MaterialProps; m != nil {
			add("cdx:crypto:relatedCryptoMaterial:type", m.Type)
			add("cdx:crypto:relatedCryptoMaterial:id", m.ID)
			add("cdx:crypto:relatedCryptoMaterial:state", m.State)
			add("cdx:crypto:relatedCryptoMaterial:algorithmRef", m.AlgorithmRef)
			add("cdx:crypto:relatedCryptoMaterial:creationDate", stamp(m.CreationDate))
			add("cdx:crypto:relatedCryptoMaterial:expirationDate", stamp(m.ExpirationDate))
			if m.Size != 0 {
				add("cdx:crypto:relatedCryptoMaterial:size", strconv.Itoa(m.Size))
			}
		}
		if p := cp.ProtoProps; p != nil {
			add("cdx:crypto:protocol:type", p.Type)
			add("cdx:crypto:protocol:version", p.Version)
			for _, s := range p.CipherSuites {
				add("cdx:crypto:protocol:cipherSuite", s.Name)
			}
			add("cdx:crypto:protocol:cryptoRefArray", strings.Join(p.CryptoRefArray, ","))
		}
	}
	if c.Evidence != nil {
		for _, oc := range c.Evidence.Occurrences {
			where := oc.Location
			if oc.Line > 0 {
				where += ":" + strconv.Itoa(oc.Line)
			}
			if ctx := oc.AdditionalContext.String(); ctx != "" {
				where += " (" + ctx + ")"
			}
			add("cdx:evidence:occurrence", where)
		}
	}
	addExtension(el, append(props, c.Properties...))
	return el
}

// addExtension hangs properties on an element as one CdxPropertiesExtension.
func addExtension(el obj, props []pqc.Property) {
	var entries []obj
	for _, p := range props {
		if p.Name == "" {
			continue
		}
		e := obj{"type": "extension_CdxPropertyEntry", "extension_cdxPropName": p.Name}
		if p.Value != "" {
			e["extension_cdxPropValue"] = p.Value
		}
		entries = append(entries, e)
	}
	if len(entries) == 0 {
		return
	}
	el["extension"] = []obj{{"type": "extension_CdxPropertiesExtension", "extension_cdxProperty": entries}}
}

func stamp(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// ContentType is the media type to serve the document with.
const ContentType = "application/spdx+json"

// FileName is a download name for subject's document.
func FileName(prefix string) string { return fmt.Sprintf("%s-cbom.spdx3.json", prefix) }
