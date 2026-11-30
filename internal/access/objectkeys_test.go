package access

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/arn"
	"github.com/r3oof-900/darb/internal/iampolicy"
	"github.com/r3oof-900/darb/internal/model"
)

const keysBucket = "arn:aws:s3:::b"

// Item 39: of the keys objectKeys offers, one is under the Allow and outside
// every Deny exactly when some key is (the attacker's choice).
func TestObjectKeysEscapeDenies(t *testing.T) {
	for _, tc := range []struct {
		allow string
		deny  []string
		want  bool
	}{
		{"orders/*", []string{"orders/2024/*"}, true}, // the attacker names orders/2025/x
		{"orders/*", []string{"*"}, false},
		{"orders/*", []string{"orders/*"}, false},
		{"orders/*", []string{"orders/?*"}, true}, // the key "orders/" itself
		{"orders/??", []string{"orders/a*", "orders/b*"}, true},
		{"orders/a", []string{"orders/?"}, false},
		{"*", []string{"orders/*", "invoices/*"}, true},
		{"*.csv", []string{"*"}, false},
	} {
		t.Run(fmt.Sprintf("%s minus %v", tc.allow, tc.deny), func(t *testing.T) {
			doc := parse(t, fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":%q}]}`, keysBucket+"/"+tc.allow))
			allow := arn.Compile(keysBucket+"/"+tc.allow, arn.Resource)
			got := slices.ContainsFunc(objectKeys(keysBucket, []*model.PolicyDocument{doc}), func(k objectKey) bool {
				object := keysBucket + "/" + k.key
				return allow.Match(object) && !slices.ContainsFunc(tc.deny, func(d string) bool {
					return arn.Compile(keysBucket+"/"+d, arn.Resource).Match(object)
				})
			})
			if got != tc.want {
				t.Fatalf("a key escapes: %t, want %t", got, tc.want)
			}
		})
	}
}

// A key under an encryption context condition is offered (the read and the
// decrypt share the key), and a pattern darb cannot fill keeps the
// unresolved key, so its decision stays UNKNOWN.
func TestObjectKeysContextAndUnresolved(t *testing.T) {
	doc := parse(t, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":"kms:Decrypt","Resource":"*","Condition":{"StringLike":{"kms:EncryptionContext:aws:s3:arn":"`+keysBucket+`/orders/2025/*"}}},
		{"Effect":"Allow","Action":"s3:GetObject","Resource":"`+keysBucket+`/home/${aws:username}/*"}]}`)
	keys := objectKeys(keysBucket, []*model.PolicyDocument{doc})
	if !slices.ContainsFunc(keys, func(k objectKey) bool {
		return strings.HasPrefix(k.key, "orders/2025/") && k.covers == "objects under "+keysBucket+"/orders/2025/"
	}) {
		t.Errorf("no key under the context's prefix: %q", keys)
	}
	if !slices.Contains(keys, unresolvedKey()) {
		t.Errorf("a policy variable left no unresolved key: %q", keys)
	}
	if keys[0].key != anyKey || keys[0].covers != "" {
		t.Errorf("any key is not tried first: %q", keys)
	}
}

func parse(t *testing.T, doc string) *model.PolicyDocument {
	t.Helper()
	d, err := iampolicy.Parse([]byte(doc), &iampolicy.Options{ID: "p", Kind: model.PolicyIdentity, Placeholders: true})
	if err != nil {
		t.Fatal(err)
	}
	return d
}
