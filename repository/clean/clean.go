// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package clean checks what is about to be stored. Nearly everything in the
// database was written by someone else: a page, a registration, a banner, a
// record another party published. The repositories pass every asset,
// property and relation through this package before they store it, so no
// writer can skip the check.
//
// An asset's fields say what the asset is, and are compared, searched and
// shown everywhere, so they are held to strict rules and an asset that
// breaks one is refused (Refused). What was only observed about an asset (a
// property, a relation's fields, a service's output and attributes, a
// registration's raw text) is evidence: it is kept as found, apart from what
// no database stores the same way, and cut at MaxEvidence.
package clean

import (
	"reflect"
	"strings"
	"unicode/utf8"

	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

const (
	// MaxField is the most bytes a field of an asset may have.
	MaxField = 8 << 10
	// MaxEvidence is the most bytes kept of one value of evidence.
	MaxEvidence = 256 << 10
	// MaxName and MaxLabel are the most bytes of a host name and of one of
	// its labels, and MaxEmail of an email address.
	MaxName  = 253
	MaxLabel = 63
	MaxEmail = 254
)

// Refused is the error for a value that is not stored. It names the kind of
// thing, the field and the rule, and never the value: the value is what
// cannot be trusted, and the error is logged and counted by its text.
type Refused struct {
	Kind, Field, Why string
}

func (r *Refused) Error() string {
	return "refused " + r.Kind + " " + r.Field + ": it " + r.Why
}

// evidence are the fields of an asset that hold what was observed, by the
// asset's type and the field's JSON name.
var evidence = map[oam.AssetType]map[string]bool{
	oam.Service:      {"output": true, "attributes": true},
	oam.DomainRecord: {"raw": true},
	oam.AutnumRecord: {"raw": true},
	oam.IPNetRecord:  {"raw": true},
}

// schemes are the URL schemes that are stored: the ones collection follows
// and reports. A javascript:, data: or file: URL is text from a page that
// names no place on a network.
var schemes = map[string]bool{"http": true, "https": true, "ftp": true, "ftps": true, "sftp": true, "ws": true,
	"wss": true, "git": true, "ssh": true, "s3": true, "gs": true, "ldap": true, "ldaps": true, "smb": true,
	"rtsp": true, "mailto": true, "tel": true}

// Asset checks an asset that is about to be stored, and returns Refused for
// one that breaks a rule. The evidence it holds is cleaned in place.
func Asset(a oam.Asset) error {
	if a == nil || reflect.ValueOf(a).Kind() != reflect.Pointer || reflect.ValueOf(a).IsNil() {
		return nil
	}
	kind := string(a.AssetType())
	switch t := a.(type) {
	case *oamdns.FQDN:
		if why := HostName(t.Name); why != "" {
			return &Refused{Kind: kind, Field: "name", Why: why}
		}
	case *oamurl.URL:
		s := strings.ToLower(t.Scheme)
		if raw, _, ok := strings.Cut(t.Raw, ":"); s == "" && ok {
			s = strings.ToLower(raw)
		}
		if !schemes[s] {
			return &Refused{Kind: kind, Field: "scheme", Why: "is not a scheme that is stored"}
		}
	case *oamgen.Identifier:
		if t.Type == oamgen.EmailAddress {
			if why := Email(t.ID); why != "" {
				return &Refused{Kind: kind, Field: "id", Why: why}
			}
		}
	}
	return fields(reflect.ValueOf(a).Elem(), kind, evidence[a.AssetType()], false)
}

// Property cleans a property that is about to be stored. A property is
// evidence, so it is never refused.
func Property(p oam.Property) {
	if v := reflect.ValueOf(p); p != nil && v.Kind() == reflect.Pointer && !v.IsNil() {
		_ = fields(v.Elem(), "", nil, true)
	}
}

// Relation cleans the fields of a relation that is about to be stored.
func Relation(r oam.Relation) {
	if v := reflect.ValueOf(r); r != nil && v.Kind() == reflect.Pointer && !v.IsNil() {
		_ = fields(v.Elem(), "", nil, true)
	}
}

// HostName returns why name is no host name to store, or "". A name is
// stored as DNS has it: lower case, without the dot at its end, its labels
// of letters, digits, hyphens and underscores, a name in another script in
// its ASCII form (xn--).
func HostName(name string) string {
	switch {
	case name == "":
		return "is empty"
	case len(name) > MaxName:
		return "is longer than a host name can be"
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > MaxLabel {
			return "has a label that is empty or too long"
		}
		for i := 0; i < len(label); i++ {
			switch c := label[i]; {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			case c >= 'A' && c <= 'Z':
				return "has capital letters"
			default:
				return "has a character no host name has"
			}
		}
	}
	return ""
}

// Email returns why addr is no email address to store, or "".
func Email(addr string) string {
	local, host, ok := strings.Cut(addr, "@")
	switch {
	case !ok || local == "" || strings.Contains(host, "@"):
		return "is not one mailbox at one host"
	case len(addr) > MaxEmail:
		return "is longer than an email address can be"
	case strings.ContainsAny(local, " \t\r\n<>()[],;:\\\""):
		return "has a character no mailbox has"
	}
	if why := HostName(strings.ToLower(host)); why != "" {
		return "names a host that " + why
	}
	return ""
}

// fields checks or cleans every text value of the struct v: its strings,
// its lists of strings and its maps of them, and those of the structs in
// it. lenient cleans all of them as evidence; otherwise the fields named in
// ev are cleaned and the others checked.
func fields(v reflect.Value, kind string, ev map[string]bool, lenient bool) error {
	if v.Kind() != reflect.Struct {
		return nil
	}
	for i := 0; i < v.NumField(); i++ {
		sf := v.Type().Field(i)
		if !sf.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(sf.Tag.Get("json"), ",")
		if name == "" {
			name = sf.Name
		}
		if why := value(v.Field(i), lenient || ev[name]); why != "" {
			return &Refused{Kind: kind, Field: name, Why: why}
		}
	}
	return nil
}

// value checks or cleans one value, and returns why it is refused, or "".
func value(f reflect.Value, lenient bool) string {
	switch f.Kind() {
	case reflect.String:
		if !lenient {
			return Strict(f.String())
		}
		if s := f.String(); f.CanSet() {
			if c := Evidence(s); c != s {
				f.SetString(c)
			}
		}
	case reflect.Slice, reflect.Array:
		if k := f.Type().Elem().Kind(); k != reflect.String && k != reflect.Struct && k != reflect.Pointer {
			return ""
		}
		for i := 0; i < f.Len(); i++ {
			if why := value(f.Index(i), lenient); why != "" {
				return why
			}
		}
	case reflect.Map:
		if f.Type().Key().Kind() != reflect.String {
			return ""
		}
		for _, k := range f.MapKeys() {
			if why := Strict(k.String()); why != "" && !lenient {
				return why
			}
			// a map's values cannot be set in place
			e := reflect.New(f.Type().Elem()).Elem()
			e.Set(f.MapIndex(k))
			if e.Kind() == reflect.Slice {
				e.Set(reflect.AppendSlice(reflect.MakeSlice(e.Type(), 0, e.Len()), e))
			}
			if why := value(e, lenient); why != "" {
				return why
			}
			if lenient {
				// a key is text a server sent too: it is kept as evidence
				// is, under the key it cleans to
				if c := Evidence(k.String()); c != k.String() {
					f.SetMapIndex(k, reflect.Value{})
					k = reflect.ValueOf(c).Convert(f.Type().Key())
				}
				f.SetMapIndex(k, e)
			}
		}
	case reflect.Pointer:
		if !f.IsNil() {
			return value(f.Elem(), lenient)
		}
	case reflect.Struct:
		if err := fields(f, "", nil, lenient); err != nil {
			return err.(*Refused).Field + " " + err.(*Refused).Why
		}
	}
	return ""
}

// Strict returns why s is no text for a field of an asset, or "": it is
// valid UTF-8 of at most MaxField bytes, without a NUL, without a control
// character other than a tab or a line's end (an escape sequence rewrites
// what a terminal shows), and without a character that turns the direction
// of the text around it (it makes a name read as another).
func Strict(s string) string {
	switch {
	case len(s) > MaxField:
		return "is too long"
	// said without the encoding's name: a refusal is counted by its text
	// with every number in it read as one, which made this "UTF-N"
	case !utf8.ValidString(s):
		return "is not valid Unicode text"
	}
	for _, r := range s {
		switch {
		case r == 0:
			return "has a NUL character"
		case r == '\t' || r == '\n' || r == '\r':
		case r < 0x20 || (r >= 0x7f && r <= 0x9f):
			return "has a control character"
		case (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			// no apostrophe: a refusal's count ends its text at a quote
			return "has a character that turns the direction of the text"
		}
	}
	return ""
}

// Evidence returns s as it is stored as evidence: as found, without the
// NUL characters and the invalid UTF-8 that PostgreSQL refuses and the
// other databases store differently, and cut at MaxEvidence.
func Evidence(s string) string {
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	if len(s) > MaxEvidence {
		// a character cut in two goes with the cut
		s = strings.ToValidUTF8(s[:MaxEvidence], "")
	}
	return s
}
