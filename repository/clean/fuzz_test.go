// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package clean

import (
	"strings"
	"testing"
	"unicode/utf8"

	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

// The cleanser stands at the database's door: every value a plugin stores
// passes it, and most of them are text someone else wrote. Each fuzz test
// holds one of its rules to what the databases rely on, whatever the
// input; the seeds run with the other tests, and `go test -fuzz=<name>`
// searches on.

// counted reports whether a refusal's reason reads the same once it is
// counted: a count is kept by the reason's text up to its first quote, with
// every number read as one.
func counted(why string) bool {
	return !strings.ContainsAny(why, "0123456789\"'`") && why == strings.TrimSpace(why)
}

// storable reports whether every database takes s as it is: PostgreSQL
// refuses a NUL and bytes that are no text, and the others keep them
// differently.
func storable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

// A field that passes is text every database takes, within its bound, with
// nothing that rewrites what a terminal shows or the direction a name
// reads in; and it is kept as it is when it is evidence.
func FuzzStrict(f *testing.F) {
	for _, seed := range []string{"OWASP Foundation", "a\tb\r\nc", "é日本語 🙂", "a\x00b", "\x1b[31mred", "\xff\xfe",
		"\xc3", "abc\u202edcba", "\u2066x\u2069", "\u0085", "\x7f", strings.Repeat("x", MaxField),
		strings.Repeat("x", MaxField+1), strings.Repeat("é", MaxField/2) + "é", ""} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, s string) {
		why := Strict(s)
		if !counted(why) {
			t.Fatalf("the reason %q is not counted as it reads", why)
		}
		if why != "" {
			return
		}
		if !storable(s) || len(s) > MaxField {
			t.Fatalf("%q passed as a field", s)
		}
		for _, r := range s {
			if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || (r >= 0x7f && r <= 0x9f) ||
				(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
				t.Fatalf("%q passed as a field with %U in it", s, r)
			}
		}
		if got := Evidence(s); got != s {
			t.Fatalf("a field that passes is changed as evidence: %q to %q", s, got)
		}
	})
}

// Evidence is kept as found, but for what no database takes: what is kept
// is storable, within its bound, and cleaning it again changes nothing.
func FuzzEvidence(f *testing.F) {
	for _, seed := range []string{"220 mail.example.com ESMTP", "a\x00b\x00", "\xff\xfe\x00", "\x1b[31mred\u202e",
		strings.Repeat("é", MaxEvidence/2) + "é", strings.Repeat("\xff", MaxEvidence/2), strings.Repeat("\x00", 9), ""} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, s string) {
		got := Evidence(s)
		if !storable(got) || len(got) > MaxEvidence {
			t.Fatalf("%d bytes of evidence kept as %d, storable %t", len(s), len(got), storable(got))
		}
		if again := Evidence(got); again != got {
			t.Fatalf("cleaning evidence twice changes it")
		}
		if storable(s) && len(s) <= MaxEvidence && got != s {
			t.Fatalf("evidence every database takes was changed: %q to %q", s, got)
		}
	})
}

// A host name that passes is as DNS has it: lower case, within its bounds,
// of labels that are not empty and hold only what a label holds.
func FuzzHostName(f *testing.F) {
	for _, seed := range []string{"www.example.com", "_dmarc.example.com", "xn--bcher-kva.example", "localhost",
		"198.51.100.7", "WWW.example.com", "www.example.com.", ".example.com", "a..b", "exa mple.com", "bücher.example",
		"a\x00.example.com", strings.Repeat("a", MaxLabel) + ".example.com", strings.Repeat("a", MaxLabel+1) + ".example.com",
		strings.Repeat("a.", MaxName/2) + "a", strings.Repeat("a.", MaxName/2) + "ab", "*.example.com", ""} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, name string) {
		why := HostName(name)
		if !counted(why) {
			t.Fatalf("the reason %q is not counted as it reads", why)
		}
		accepted := Asset(&oamdns.FQDN{Name: name}) == nil
		if accepted != (why == "") {
			t.Fatalf("the name %q: stored %t, and the rule says %q", name, accepted, why)
		}
		if why != "" {
			return
		}
		if name == "" || len(name) > MaxName || name != strings.ToLower(name) || Strict(name) != "" {
			t.Fatalf("%q passed as a host name", name)
		}
		for _, label := range strings.Split(name, ".") {
			if label == "" || len(label) > MaxLabel || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
				t.Fatalf("%q passed as a host name with the label %q", name, label)
			}
		}
	})
}

// An email address that is stored is one mailbox at one host name, within
// its bound, and text every database takes.
func FuzzEmail(f *testing.F) {
	for _, seed := range []string{"security@example.com", "First.Last+tag@Example.COM", "a@b", "@example.com", "a@",
		"a@b@example.com", "a b@example.com", "<a@example.com>", "a\x00@example.com", "a\x1b@example.com",
		"\xff@example.com", "a@exa mple.com", "a@198.51.100.7", "a@.example.com", "a@example.com.",
		strings.Repeat("a", MaxEmail) + "@example.com", "mailto:a@example.com", ""} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, addr string) {
		why := Email(addr)
		if !counted(why) {
			t.Fatalf("the reason %q is not counted as it reads", why)
		}
		err := Asset(&oamgen.Identifier{UniqueID: "email:" + addr, ID: addr, Type: oamgen.EmailAddress})
		if why != "" && err == nil {
			t.Fatalf("the address %q was stored, and the rule says %q", addr, why)
		}
		if err != nil {
			return
		}
		local, host, _ := strings.Cut(addr, "@")
		if local == "" || strings.Count(addr, "@") != 1 || len(addr) > MaxEmail || HostName(strings.ToLower(host)) != "" ||
			!storable(addr) || strings.ContainsAny(local, " \t\r\n<>()[],;:\\\"") {
			t.Fatalf("%q was stored as an email address", addr)
		}
	})
}

// Whatever an asset holds, it is refused or stored; one that is stored
// holds only what every database takes, in its fields, in its evidence and
// in the keys its evidence is kept under.
func FuzzAsset(f *testing.F) {
	f.Add("www.example.com", "https://www.example.com/", "Acme", "Server")
	f.Add("a\x00b", "javascript:1", "\xff\x1b", "X-\x00Powered-By")
	f.Add("", "HTTPS://www.example.com/\u202e", strings.Repeat("é", MaxEvidence/2)+"é", "\xff")
	f.Add("example.com", "data:text/html,x", "\x00", "")
	f.Add("example.com", "no scheme", "text", "k\x00")

	f.Fuzz(func(t *testing.T, name, raw, text, key string) {
		if Asset(&oamdns.FQDN{Name: name}) == nil && (HostName(name) != "" || !utf8.ValidString(name)) {
			t.Errorf("the host name %q was stored", name)
		}

		if Asset(&oamurl.URL{Raw: raw}) == nil {
			scheme, _, found := strings.Cut(raw, ":")
			if !found || !schemes[strings.ToLower(scheme)] || Strict(raw) != "" {
				t.Errorf("the URL %q was stored", raw)
			}
		}

		svc := &oamplat.Service{ID: "1", Output: text, Attributes: map[string][]string{"k": {text}, key: {text, "ok"}}}
		if err := Asset(svc); err != nil {
			t.Fatal(err)
		}
		if !storable(svc.Output) || len(svc.Output) > MaxEvidence {
			t.Errorf("the evidence %q was kept as %q", text, svc.Output)
		}
		if len(svc.Attributes) == 0 || len(svc.Attributes) > 2 {
			t.Errorf("two attributes were kept as %d", len(svc.Attributes))
		}
		for k, values := range svc.Attributes {
			if !storable(k) {
				t.Errorf("evidence was kept under the key %q", k)
			}
			for _, v := range values {
				if !storable(v) {
					t.Errorf("the evidence %q was kept as %q", text, v)
				}
			}
		}
		if again := Asset(svc); again != nil {
			t.Errorf("a service that was stored is refused the second time: %v", again)
		}

		svc.ID = text
		if Asset(svc) == nil && Strict(text) != "" {
			t.Errorf("a service was stored under the ID %q", text)
		}

		p := &oamgen.SimpleProperty{PropertyName: key, PropertyValue: text}
		Property(p)
		if !storable(p.PropertyName) || !storable(p.PropertyValue) {
			t.Errorf("the property %q: %q was kept as %q: %q", key, text, p.PropertyName, p.PropertyValue)
		}
	})
}

// A refusal is counted by its text, where every number is read as one and
// a quote ends it: no rule's reason holds either.
func TestRefusalsAreCountedAsTheyRead(t *testing.T) {
	reasons := []string{Strict("\xff"), Strict("\x00"), Strict("\x1b"), Strict("\u202e"), Strict(strings.Repeat("x", MaxField+1)),
		HostName(""), HostName("A.example"), HostName("a..b"), HostName("a b"), HostName(strings.Repeat("a", MaxName+1)),
		Email("a"), Email("a b@example.com"), Email("a@b c"), Email(strings.Repeat("a", MaxEmail) + "@example.com")}
	seen := map[string]bool{}
	for _, why := range reasons {
		if why == "" || !counted(why) {
			t.Errorf("the reason %q is not counted as it reads", why)
		}
		seen[why] = true
	}
	if len(seen) < 9 {
		t.Errorf("only %d reasons were seen: %v", len(seen), seen)
	}
	if err := Asset(&oamurl.URL{Raw: "javascript:1"}); err == nil || !counted(err.Error()) {
		t.Errorf("a refused URL is counted as %v", err)
	}
}
