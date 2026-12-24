package release

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"runtime/debug"
	"strings"
	"time"
)

// SBOMOptions describe the binary a bill of materials is for.
type SBOMOptions struct {
	Name      string    // the binary's name, such as authz
	Version   string    // the release version
	Target    Target    // the platform it was built for
	SHA256    string    // hex digest of the binary
	License   string    // SPDX license expression of the main module, or "" for NOASSERTION
	Created   time.Time // the commit's time (SOURCE_DATE_EPOCH)
	Namespace string    // URI prefix of the document namespace
}

// SPDX 2.3 JSON, the fields this package writes.
type spdxDoc struct {
	SPDXVersion       string             `json:"spdxVersion"`
	DataLicense       string             `json:"dataLicense"`
	SPDXID            string             `json:"SPDXID"`
	Name              string             `json:"name"`
	DocumentNamespace string             `json:"documentNamespace"`
	CreationInfo      spdxCreation       `json:"creationInfo"`
	Packages          []spdxPackage      `json:"packages"`
	Relationships     []spdxRelationship `json:"relationships"`
}

type spdxCreation struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

type spdxPackage struct {
	SPDXID                string         `json:"SPDXID"`
	Name                  string         `json:"name"`
	VersionInfo           string         `json:"versionInfo,omitempty"`
	Supplier              string         `json:"supplier"`
	DownloadLocation      string         `json:"downloadLocation"`
	FilesAnalyzed         bool           `json:"filesAnalyzed"`
	Checksums             []spdxChecksum `json:"checksums,omitempty"`
	LicenseConcluded      string         `json:"licenseConcluded"`
	LicenseDeclared       string         `json:"licenseDeclared"`
	CopyrightText         string         `json:"copyrightText"`
	PrimaryPackagePurpose string         `json:"primaryPackagePurpose,omitempty"`
	Comment               string         `json:"comment,omitempty"`
	ExternalRefs          []spdxRef      `json:"externalRefs,omitempty"`
}

type spdxChecksum struct {
	Algorithm     string `json:"algorithm"`
	ChecksumValue string `json:"checksumValue"`
}

type spdxRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

type spdxRelationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
}

const noAssertion = "NOASSERTION"

// SBOM writes an SPDX 2.3 JSON document for a Go binary from its build
// information (debug/buildinfo.ReadFile). It describes one package for the
// binary, with its SHA-256 and the build settings, which depends on the
// main module, the Go standard library of the toolchain and every module
// linked into it, each with its package URL and go.sum hash. A replaced
// module is listed as its replacement, with the original named in the
// comment. The document is a function of its inputs: its namespace ends in
// the binary's digest and its creation time is opts.Created.
func SBOM(bi *debug.BuildInfo, opts SBOMOptions) ([]byte, error) {
	if bi == nil || bi.Main.Path == "" {
		return nil, errors.New("release: the binary has no module build information")
	}
	if opts.Name == "" || opts.Namespace == "" || opts.Created.IsZero() {
		return nil, errors.New("release: SBOM needs a name, a namespace and a creation time")
	}
	if err := CheckVersion(opts.Version); err != nil {
		return nil, err
	}
	if len(opts.SHA256) != 64 || strings.ToLower(opts.SHA256) != opts.SHA256 {
		return nil, errors.New("release: SBOM needs the binary's hex SHA-256")
	}
	ns, err := url.Parse(opts.Namespace)
	if err != nil || ns.Scheme == "" || ns.Host == "" || ns.RawQuery != "" || ns.Fragment != "" {
		return nil, fmt.Errorf("release: namespace %q is not an absolute URI without a query or fragment", opts.Namespace)
	}
	license := opts.License
	if license == "" {
		license = noAssertion
	}
	base := Base(opts.Name, opts.Version, opts.Target)
	doc := spdxDoc{
		SPDXVersion:       "SPDX-2.3",
		DataLicense:       "CC0-1.0",
		SPDXID:            "SPDXRef-DOCUMENT",
		Name:              base,
		DocumentNamespace: strings.TrimSuffix(opts.Namespace, "/") + "/" + base + "-" + opts.SHA256,
		CreationInfo: spdxCreation{
			Created:  opts.Created.UTC().Format("2006-01-02T15:04:05Z"),
			Creators: []string{"Tool: authz-release", "Organization: authz"},
		},
	}

	var settings []string
	for _, s := range bi.Settings {
		settings = append(settings, s.Key+"="+s.Value)
	}
	binary := spdxPackage{
		SPDXID:                "SPDXRef-Binary",
		Name:                  opts.Target.Exe(opts.Name),
		VersionInfo:           opts.Version,
		Supplier:              noAssertion,
		DownloadLocation:      noAssertion,
		Checksums:             []spdxChecksum{{"SHA256", opts.SHA256}},
		LicenseConcluded:      license,
		LicenseDeclared:       license,
		CopyrightText:         noAssertion,
		PrimaryPackagePurpose: "APPLICATION",
		Comment:               "Built by " + bi.GoVersion + " for " + opts.Target.String() + " from " + bi.Path + ". Build settings: " + strings.Join(settings, " "),
		ExternalRefs: []spdxRef{purlRef(bi.Main.Path, opts.Version,
			"goarch="+opts.Target.GOARCH+"&goos="+opts.Target.GOOS)},
	}
	doc.Packages = append(doc.Packages, binary)
	doc.Relationships = append(doc.Relationships, spdxRelationship{"SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-Binary"})

	add := func(id, name, version, sum, comment, license string, ref spdxRef) {
		p := spdxPackage{
			SPDXID: id, Name: name, VersionInfo: version,
			Supplier: noAssertion, DownloadLocation: noAssertion,
			LicenseConcluded: noAssertion, LicenseDeclared: license, CopyrightText: noAssertion,
			PrimaryPackagePurpose: "LIBRARY", ExternalRefs: []spdxRef{ref},
		}
		if p.LicenseDeclared == "" {
			p.LicenseDeclared = noAssertion
		}
		if sum != "" {
			comment = strings.TrimSpace("go.sum " + sum + ". " + comment)
		}
		p.Comment = comment
		if id != "SPDXRef-Module-main" && id != "SPDXRef-Module-stdlib" {
			p.DownloadLocation = "https://proxy.golang.org/" + escapeModule(name) + "/@v/" + escapeModule(version) + ".zip"
		}
		doc.Packages = append(doc.Packages, p)
		doc.Relationships = append(doc.Relationships, spdxRelationship{"SPDXRef-Binary", "DEPENDS_ON", id})
	}

	add("SPDXRef-Module-main", bi.Main.Path, opts.Version, "", "The main module.", license,
		purlRef(bi.Main.Path, opts.Version, ""))
	goVersion := strings.TrimPrefix(bi.GoVersion, "go")
	add("SPDXRef-Module-stdlib", "stdlib", bi.GoVersion, "", "The Go standard library.", "BSD-3-Clause",
		purlRef("stdlib", goVersion, ""))
	seen := map[string]bool{}
	for i, m := range bi.Deps {
		mod, comment := m, ""
		if m.Replace != nil {
			mod = m.Replace
			comment = "Replaces " + m.Path + "@" + m.Version + "."
		}
		if mod.Path == "" || mod.Version == "" {
			return nil, fmt.Errorf("release: dependency %q has no version (a replacement by a directory?)", m.Path)
		}
		key := mod.Path + "@" + mod.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		add(fmt.Sprintf("SPDXRef-Module-%d-%s", i, spdxIDPart(mod.Path)), mod.Path, mod.Version, mod.Sum, comment, "",
			purlRef(mod.Path, mod.Version, ""))
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// purlRef is the package URL of a Go module: pkg:golang/<path>@<version>,
// each path element percent-encoded.
func purlRef(modPath, version, qualifiers string) spdxRef {
	elems := strings.Split(modPath, "/")
	for i, e := range elems {
		elems[i] = url.PathEscape(e)
	}
	loc := "pkg:golang/" + strings.Join(elems, "/") + "@" + url.PathEscape(version)
	if qualifiers != "" {
		loc += "?" + qualifiers
	}
	return spdxRef{"PACKAGE-MANAGER", "purl", loc}
}

// escapeModule is the module proxy's case encoding: each upper-case letter
// becomes "!" and its lower-case form.
func escapeModule(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// spdxIDPart keeps the characters an SPDX identifier may hold (letters,
// digits, "." and "-") and turns the rest into "-".
func spdxIDPart(s string) string {
	b := []byte(s)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			b[i] = '-'
		}
	}
	return string(b)
}
