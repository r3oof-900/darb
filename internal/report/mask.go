package report

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/r3oof-900/darb/pkg/schema"
)

// An AWS account ID is 12 digits. The reports people read and share (HTML,
// Markdown) and the panel show it masked, its last four digits kept:
// "XXXX…0267". The JSON, SARIF and JUnit documents keep it whole: tools
// read them, and their formats never change.
const (
	accountDigits = 12
	accountKept   = 4
	accountMask   = "XXXX…"
)

// MaskAccountIDs returns s with every AWS account ID masked: a run of
// exactly 12 ASCII digits with no letter or digit on either side (in an
// ARN, between its colons; alone; in a sentence). A longer or shorter run
// of digits, or one inside a hexadecimal hash, is left as it is.
func MaskAccountIDs(s string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		if !isDigit(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isDigit(s[j]) {
			j++
		}
		if j-i == accountDigits && (i == 0 || !isLetter(s[i-1])) && (j == len(s) || !isLetter(s[j])) {
			b.WriteString(s[last:i])
			b.WriteString(accountMask)
			b.WriteString(s[j-accountKept : j])
			last = j
		}
		i = j
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func isDigit(c byte) bool  { return c >= '0' && c <= '9' }
func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// MaskedAccounts returns a copy of r whose every text has its account IDs
// masked (MaskAccountIDs); r itself is not changed. HTML and Markdown are
// written from this copy.
func MaskedAccounts(r *schema.Report) (*schema.Report, error) {
	data, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("report: mask: %w", err)
	}
	var c schema.Report
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("report: mask: %w", err)
	}
	maskValue(reflect.ValueOf(&c).Elem())
	return &c, nil
}

// maskValue masks every string reachable from v, map keys included
// (numbers and booleans hold no account ID).
func maskValue(v reflect.Value) {
	k := v.Kind()
	if k == reflect.String && v.CanSet() {
		v.SetString(MaskAccountIDs(v.String()))
	}
	if (k == reflect.Pointer || k == reflect.Interface) && !v.IsNil() {
		maskValue(v.Elem())
	}
	if k == reflect.Struct {
		for i := range v.NumField() {
			maskValue(v.Field(i))
		}
	}
	if k == reflect.Slice || k == reflect.Array {
		for i := range v.Len() {
			maskValue(v.Index(i))
		}
	}
	if k == reflect.Map {
		maskMap(v)
	}
}

// maskMap rebuilds a map with its keys and values masked (a map's values
// cannot be set in place).
func maskMap(v reflect.Value) {
	if v.IsNil() {
		return
	}
	out := reflect.MakeMapWithSize(v.Type(), v.Len())
	iter := v.MapRange()
	for iter.Next() {
		k := reflect.New(v.Type().Key()).Elem()
		k.Set(iter.Key())
		maskValue(k)
		val := reflect.New(v.Type().Elem()).Elem()
		val.Set(iter.Value())
		maskValue(val)
		out.SetMapIndex(k, val)
	}
	v.Set(out)
}
