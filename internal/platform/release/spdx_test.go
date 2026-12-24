package release

import (
	"bytes"
	"encoding/json"
	"regexp"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

func testBuildInfo() *debug.BuildInfo {
	return &debug.BuildInfo{
		GoVersion: "go1.27.5",
		Path:      "github.com/laiwf94/authz/cmd/authz",
		Main:      debug.Module{Path: "github.com/laiwf94/authz", Version: "(devel)"},
		Deps: []*debug.Module{
			{Path: "github.com/BurntSushi/toml", Version: "v1.4.0", Sum: "h1:abc="},
			{Path: "golang.org/x/crypto", Version: "v0.30.0", Sum: "h1:def="},
			{Path: "example.com/old", Version: "v1.0.0", Sum: "h1:old=",
				Replace: &debug.Module{Path: "example.com/new", Version: "v1.1.0", Sum: "h1:new="}},
			// A second module replaced by the same one is listed once.
			{Path: "example.com/older", Version: "v0.9.0",
				Replace: &debug.Module{Path: "example.com/new", Version: "v1.1.0", Sum: "h1:new="}},
		},
		Settings: []debug.BuildSetting{
			{Key: "-trimpath", Value: "true"}, {Key: "CGO_ENABLED", Value: "0"},
			{Key: "GOOS", Value: "linux"}, {Key: "vcs.revision", Value: "4516697"},
		},
	}
}

func testOptions() SBOMOptions {
	return SBOMOptions{
		Name: "authz", Version: "v1.2.3", Target: Target{"linux", "arm64"},
		SHA256: Sum([]byte("binary")), License: "MIT", Created: epoch,
		Namespace: "https://github.com/laiwf94/authz/releases/spdx/",
	}
}

func TestSBOM(t *testing.T) {
	out, err := SBOM(testBuildInfo(), testOptions())
	if err != nil {
		t.Fatal(err)
	}
	again, _ := SBOM(testBuildInfo(), testOptions())
	if !bytes.Equal(out, again) {
		t.Fatal("two documents for one binary differ")
	}
	var doc spdxDoc
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc.SPDXVersion != "SPDX-2.3" || doc.DataLicense != "CC0-1.0" || doc.SPDXID != "SPDXRef-DOCUMENT" {
		t.Errorf("header %+v", doc)
	}
	if doc.Name != "authz_v1.2.3_linux_arm64" {
		t.Errorf("name %s", doc.Name)
	}
	if want := "https://github.com/laiwf94/authz/releases/spdx/authz_v1.2.3_linux_arm64-" + Sum([]byte("binary")); doc.DocumentNamespace != want {
		t.Errorf("namespace %s", doc.DocumentNamespace)
	}
	if doc.CreationInfo.Created != "2026-12-24T01:02:03Z" || len(doc.CreationInfo.Creators) == 0 {
		t.Errorf("creation %+v", doc.CreationInfo)
	}
	// The SPDX 2.3 rules a validator checks: unique identifiers of the
	// allowed form, required fields set, relationships between elements
	// that exist, and exactly one described package.
	idForm := regexp.MustCompile(`^SPDXRef-[A-Za-z0-9.-]+$`)
	ids := map[string]spdxPackage{}
	for _, p := range doc.Packages {
		if !idForm.MatchString(p.SPDXID) {
			t.Errorf("identifier %q", p.SPDXID)
		}
		if _, dup := ids[p.SPDXID]; dup {
			t.Errorf("identifier %q twice", p.SPDXID)
		}
		ids[p.SPDXID] = p
		if p.Name == "" || p.DownloadLocation == "" || p.LicenseConcluded == "" || p.LicenseDeclared == "" || p.CopyrightText == "" || p.Supplier == "" {
			t.Errorf("package %s misses a required field: %+v", p.SPDXID, p)
		}
		if len(p.ExternalRefs) != 1 || p.ExternalRefs[0].ReferenceType != "purl" || !strings.HasPrefix(p.ExternalRefs[0].ReferenceLocator, "pkg:golang/") {
			t.Errorf("package %s refs %+v", p.SPDXID, p.ExternalRefs)
		}
	}
	describes := 0
	for _, r := range doc.Relationships {
		if r.SPDXElementID != "SPDXRef-DOCUMENT" {
			if _, ok := ids[r.SPDXElementID]; !ok {
				t.Errorf("relationship from unknown %s", r.SPDXElementID)
			}
		}
		if _, ok := ids[r.RelatedSPDXElement]; !ok {
			t.Errorf("relationship to unknown %s", r.RelatedSPDXElement)
		}
		if r.RelationshipType == "DESCRIBES" {
			describes++
		}
	}
	if describes != 1 || len(doc.Relationships) != len(doc.Packages) {
		t.Errorf("%d DESCRIBES, %d relationships for %d packages", describes, len(doc.Relationships), len(doc.Packages))
	}

	bin := ids["SPDXRef-Binary"]
	if bin.Name != "authz" || bin.VersionInfo != "v1.2.3" || bin.LicenseDeclared != "MIT" || bin.PrimaryPackagePurpose != "APPLICATION" {
		t.Errorf("binary %+v", bin)
	}
	if len(bin.Checksums) != 1 || bin.Checksums[0].Algorithm != "SHA256" || bin.Checksums[0].ChecksumValue != Sum([]byte("binary")) {
		t.Errorf("binary checksums %+v", bin.Checksums)
	}
	if got := bin.ExternalRefs[0].ReferenceLocator; got != "pkg:golang/github.com/laiwf94/authz@v1.2.3?goarch=arm64&goos=linux" {
		t.Errorf("binary purl %s", got)
	}
	if !strings.Contains(bin.Comment, "vcs.revision=4516697") || !strings.Contains(bin.Comment, "-trimpath=true") || !strings.Contains(bin.Comment, "go1.27.5") {
		t.Errorf("binary comment %s", bin.Comment)
	}
	if p := ids["SPDXRef-Module-stdlib"]; p.VersionInfo != "go1.27.5" || p.ExternalRefs[0].ReferenceLocator != "pkg:golang/stdlib@1.27.5" {
		t.Errorf("stdlib %+v", p)
	}
	if p := ids["SPDXRef-Module-main"]; p.VersionInfo != "v1.2.3" || p.DownloadLocation != noAssertion {
		t.Errorf("main %+v", p)
	}
	toml := ids["SPDXRef-Module-0-github.com-BurntSushi-toml"]
	if toml.ExternalRefs[0].ReferenceLocator != "pkg:golang/github.com/BurntSushi/toml@v1.4.0" ||
		toml.DownloadLocation != "https://proxy.golang.org/github.com/!burnt!sushi/toml/@v/v1.4.0.zip" ||
		toml.Comment != "go.sum h1:abc=." {
		t.Errorf("toml %+v", toml)
	}
	repl := ids["SPDXRef-Module-2-example.com-new"]
	if repl.VersionInfo != "v1.1.0" || !strings.Contains(repl.Comment, "h1:new=") || !strings.Contains(repl.Comment, "Replaces example.com/old@v1.0.0") {
		t.Errorf("replacement %+v", repl)
	}
	if _, ok := ids["SPDXRef-Module-3-example.com-new"]; ok {
		t.Error("a module replacing two others is listed twice")
	}
	if len(doc.Packages) != 6 {
		t.Errorf("%d packages", len(doc.Packages))
	}

	// Windows binaries are named with .exe; no license is NOASSERTION.
	o := testOptions()
	o.Target, o.License = Target{"windows", "amd64"}, ""
	out, err = SBOM(testBuildInfo(), o)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, []byte(`"name": "authz.exe"`)) || !bytes.Contains(out, []byte(`"licenseDeclared": "NOASSERTION"`)) {
		t.Errorf("windows document:\n%s", out)
	}
}

// The test binary's own build information gives a document too: the
// module with all its dependencies.
func TestSBOMFromRunningBinary(t *testing.T) {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Skip("no build information")
	}
	out, err := SBOM(bi, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, []byte(`"pkg:golang/github.com/laiwf94/authz@v1.2.3?goarch=arm64\u0026goos=linux"`)) {
		t.Errorf("document:\n%.2000s", out)
	}
}

func TestSBOMRefusals(t *testing.T) {
	cases := map[string]func(*debug.BuildInfo, *SBOMOptions) *debug.BuildInfo{
		"no build info": func(*debug.BuildInfo, *SBOMOptions) *debug.BuildInfo { return nil },
		"no main module": func(b *debug.BuildInfo, _ *SBOMOptions) *debug.BuildInfo {
			b.Main.Path = ""
			return b
		},
		"directory replacement": func(b *debug.BuildInfo, _ *SBOMOptions) *debug.BuildInfo {
			b.Deps[0].Replace = &debug.Module{Path: "../toml"}
			return b
		},
		"bad version":  func(b *debug.BuildInfo, o *SBOMOptions) *debug.BuildInfo { o.Version = "1.2.3"; return b },
		"no name":      func(b *debug.BuildInfo, o *SBOMOptions) *debug.BuildInfo { o.Name = ""; return b },
		"no time":      func(b *debug.BuildInfo, o *SBOMOptions) *debug.BuildInfo { o.Created = time.Time{}; return b },
		"short digest": func(b *debug.BuildInfo, o *SBOMOptions) *debug.BuildInfo { o.SHA256 = "abc"; return b },
		"upper digest": func(b *debug.BuildInfo, o *SBOMOptions) *debug.BuildInfo {
			o.SHA256 = strings.ToUpper(o.SHA256)
			return b
		},
		"no namespace": func(b *debug.BuildInfo, o *SBOMOptions) *debug.BuildInfo { o.Namespace = ""; return b },
		"relative ns":  func(b *debug.BuildInfo, o *SBOMOptions) *debug.BuildInfo { o.Namespace = "/spdx"; return b },
		"namespace query": func(b *debug.BuildInfo, o *SBOMOptions) *debug.BuildInfo {
			o.Namespace = "https://x/spdx?a=b"
			return b
		},
		"namespace frag":  func(b *debug.BuildInfo, o *SBOMOptions) *debug.BuildInfo { o.Namespace = "https://x/spdx#a"; return b },
		"namespace parse": func(b *debug.BuildInfo, o *SBOMOptions) *debug.BuildInfo { o.Namespace = "https://x/%zz"; return b },
	}
	for name, mutate := range cases {
		o := testOptions()
		bi := mutate(testBuildInfo(), &o)
		if _, err := SBOM(bi, o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPurlAndProxyEscaping(t *testing.T) {
	if got := purlRef("example.com/a b/c", "v1.0.0+incompatible", "").ReferenceLocator; got != "pkg:golang/example.com/a%20b/c@v1.0.0+incompatible" {
		t.Errorf("purl %s", got)
	}
	if got := escapeModule("github.com/Azure/AZ"); got != "github.com/!azure/!a!z" {
		t.Errorf("escape %s", got)
	}
	if got := spdxIDPart("a/b_c@d.e-F9"); got != "a-b-c-d.e-F9" {
		t.Errorf("id %s", got)
	}
}
