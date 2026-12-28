// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package clean

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

func TestAssetsThatAreRefused(t *testing.T) {
	for name, a := range map[string]oam.Asset{
		"a NUL in a host name":      &oamdns.FQDN{Name: "a\x00b.example.com"},
		"invalid UTF-8":             &oamdns.FQDN{Name: "a\xffb.example.com"},
		"an escape sequence":        &oamdns.FQDN{Name: "a\x1b[2Jb.example.com"},
		"a space":                   &oamdns.FQDN{Name: "a b.example.com"},
		"capital letters":           &oamdns.FQDN{Name: "WWW.example.com"},
		"a dot at the end":          &oamdns.FQDN{Name: "www.example.com."},
		"another script":            &oamdns.FQDN{Name: "bücher.example"},
		"a wildcard":                &oamdns.FQDN{Name: "*.example.com"},
		"a name too long":           &oamdns.FQDN{Name: strings.Repeat("a.", 130) + "example.com"},
		"a label too long":          &oamdns.FQDN{Name: strings.Repeat("a", 64) + ".example.com"},
		"an empty name":             &oamdns.FQDN{},
		"a script URL":              &oamurl.URL{Raw: "javascript:alert(1)", Scheme: "javascript"},
		"a data URL with no scheme": &oamurl.URL{Raw: "data:text/html,x"},
		"a file URL":                &oamurl.URL{Raw: "file:///etc/hosts", Scheme: "file"},
		"a control character":       &oamorg.Organization{ID: "1", Name: "Acme\x1b]0;x\x07 Inc"},
		"a direction override":      &oamorg.Organization{ID: "1", Name: "Acme \u202egro.elpmaxe"},
		"a name of megabytes":       &oamorg.Organization{ID: "1", Name: strings.Repeat("A", 1<<20)},
		"an email with two hosts":   &oamgen.Identifier{UniqueID: "email:a@b@example.com", ID: "a@b@example.com", Type: oamgen.EmailAddress},
		"an email with a bad host":  &oamgen.Identifier{UniqueID: "email:a@exa mple.com", ID: "a@exa mple.com", Type: oamgen.EmailAddress},
	} {
		var refused *Refused
		if err := Asset(a); !errors.As(err, &refused) {
			t.Errorf("%s was accepted: %v", name, err)
		} else if strings.ContainsAny(err.Error(), "\x00\x1b") || len(err.Error()) > 200 {
			t.Errorf("%s: the error carries the value: %q", name, err.Error())
		}
	}
}

func TestAssetsThatAreStored(t *testing.T) {
	for name, a := range map[string]oam.Asset{
		"a host name":           &oamdns.FQDN{Name: "www.example.com"},
		"a service name":        &oamdns.FQDN{Name: "_dmarc.example.com"},
		"an ASCII form":         &oamdns.FQDN{Name: "xn--bcher-kva.example"},
		"a URL with a password": &oamurl.URL{Raw: "https://user:pass@www.example.com/", Scheme: "https", Username: "user", Password: "pass", Host: "www.example.com"},
		"a name in any script":  &oamorg.Organization{ID: "1", Name: "Ακμή Α.Ε. — 株式会社 شركة"},
		"lines in a name":       &oamorg.Organization{ID: "1", Name: "Acme\nIncorporated"},
		"an email":              &oamgen.Identifier{UniqueID: "email:Jane.Doe@Example.com", ID: "Jane.Doe@Example.com", Type: oamgen.EmailAddress},
		"another identifier":    &oamgen.Identifier{UniqueID: "lei:5493001KJTIIGC8Y1R12", ID: "5493001KJTIIGC8Y1R12", Type: "lei"},
		"nothing":               nil,
	} {
		if err := Asset(a); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What was observed is kept as found, apart from what no database stores
// the same way, and an asset is not refused for it.
func TestEvidenceIsCleanedAndKept(t *testing.T) {
	svc := &oamplat.Service{ID: "1", Type: "http", Output: "220 \x1b[31mhello\x00\xff" + strings.Repeat("é", MaxEvidence),
		Attributes: map[string][]string{"Server": {"a\x00b", "ok"}}}
	if err := Asset(svc); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(svc.Output, "220 \x1b[31mhello\uFFFD") || len(svc.Output) > MaxEvidence || !utf8.ValidString(svc.Output) {
		t.Errorf("the output is %d bytes, valid %t, and begins %q", len(svc.Output), utf8.ValidString(svc.Output), svc.Output[:20])
	}
	if got := svc.Attributes["Server"]; len(got) != 2 || got[0] != "ab" || got[1] != "ok" {
		t.Errorf("the attributes are %q", got)
	}
	svc.ID = "1\x00"
	if Asset(svc) == nil {
		t.Error("a service whose own ID has a NUL was accepted")
	}

	p := &oamgen.SimpleProperty{PropertyName: "title", PropertyValue: "A\x00 title \xfe\x1b[0m"}
	Property(p)
	if p.PropertyValue != "A title \uFFFD\x1b[0m" {
		t.Errorf("the property is %q", p.PropertyValue)
	}
	r := &oamgen.SimpleRelation{Name: "node"}
	Relation(r)
	Property(nil)
	Relation(nil)
	if r.Name != "node" {
		t.Errorf("the relation is %q", r.Name)
	}
}

// A key of an evidence map is as much observed text as its values, and
// PostgreSQL refuses a NUL in a jsonb key just as it does in a value.
func TestEvidenceMapKeysAreCleaned(t *testing.T) {
	svc := &oamplat.Service{ID: "1", Type: "http",
		Attributes: map[string][]string{"Ser\x00ver": {"nginx"}, "X-\xffPowered-By": {"php"}}}
	if err := Asset(svc); err != nil {
		t.Fatal(err)
	}
	for k := range svc.Attributes {
		if !utf8.ValidString(k) || strings.ContainsRune(k, 0) {
			t.Errorf("the key %q was kept", k)
		}
	}
	if got := svc.Attributes["Server"]; len(got) != 1 || got[0] != "nginx" {
		t.Errorf("the values of the cleaned key are %q", got)
	}
	if got := svc.Attributes["X-\uFFFDPowered-By"]; len(got) != 1 || got[0] != "php" {
		t.Errorf("the values of the repaired key are %q", got)
	}
	if len(svc.Attributes) != 2 {
		t.Errorf("the map holds %d entries", len(svc.Attributes))
	}
}

func FuzzAsset(f *testing.F) {
	f.Add("www.example.com", "https://www.example.com/", "Acme")
	f.Add("a\x00b", "javascript:1", "\xff\x1b")
	f.Fuzz(func(t *testing.T, name, raw, text string) {
		if Asset(&oamdns.FQDN{Name: name}) == nil && (HostName(name) != "" || !utf8.ValidString(name)) {
			t.Errorf("the host name %q was stored", name)
		}
		_ = Asset(&oamurl.URL{Raw: raw})
		svc := &oamplat.Service{ID: "1", Output: text, Attributes: map[string][]string{text: {text}}}
		if err := Asset(svc); err != nil {
			t.Fatal(err)
		}
		if !utf8.ValidString(svc.Output) || strings.ContainsRune(svc.Output, 0) || len(svc.Output) > MaxEvidence {
			t.Errorf("the evidence %q was kept as %q", text, svc.Output)
		}
		for k := range svc.Attributes {
			if !utf8.ValidString(k) || strings.ContainsRune(k, 0) || len(k) > MaxEvidence {
				t.Errorf("the key %q was kept as %q", text, k)
			}
		}
		if Strict(text) == "" && (!utf8.ValidString(text) || strings.ContainsAny(text, "\x00\x1b")) {
			t.Errorf("%q passed as a field", text)
		}
	})
}
