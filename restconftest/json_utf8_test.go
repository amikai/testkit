package restconftest

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestInvalidUTF8JSONRejected checks that every write method refuses a JSON
// body that is not UTF-8 (RFC 8259 §8.1, RFC 7951 §5) and leaves the
// datastore untouched.
func TestInvalidUTF8JSONRejected(t *testing.T) {
	t.Parallel()
	const (
		existingPath = "example:config"
		original     = `{"name":"old"}`
	)
	yangPatch := func(value string) string {
		return `{"ietf-yang-patch:yang-patch":{"patch-id":"p1","edit":[` +
			`{"edit-id":"e1","operation":"merge","target":"/","value":` + value + `}]}}`
	}
	plain := func(value string) string { return value }

	for _, method := range []struct {
		name, method, media, path string
		body                      func(string) string
		validStatus               int
	}{
		{"post", "POST", MediaTypeJSON, "", func(value string) string { return `{"example:new":` + value + "}" }, 201},
		{"put-create", "PUT", MediaTypeJSON, "example:new", plain, 201},
		{"put-replace", "PUT", MediaTypeJSON, existingPath, plain, 204},
		{"patch", "PATCH", MediaTypeJSON, existingPath, plain, 204},
		{"yang-patch", "PATCH", MediaTypeYANGPatchJSON, existingPath, yangPatch, 200},
	} {
		for _, tc := range []struct {
			name, value string
			valid       bool
		}{
			{"valid", `{"介面":"乙太"}`, true},
			{"member-name", "{\"\x9a\":0}", false},
			{"nested-member-name", "{\"a\":{\"\x9a\":0}}", false},
			{"string-value", "{\"name\":\"\x9a\"}", false},
			{"truncated-rune", "{\"name\":\"\xe4\xbb\"}", false},
			{"encoded-surrogate", "{\"name\":\"\xed\xa0\x80\"}", false},
		} {
			t.Run(method.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				srv := NewServer(t)
				srv.SetDatastoreResource(DatastoreRunning, existingPath, []byte(original))

				req, err := http.NewRequest(method.method, srv.URL+"/restconf/data/"+method.path, strings.NewReader(method.body(tc.value)))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", method.media)
				resp, err := srv.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				if tc.valid {
					if resp.StatusCode != method.validStatus {
						t.Fatalf("status = %d, want %d: %s", resp.StatusCode, method.validStatus, body)
					}
					return
				}
				if resp.StatusCode != 400 || !strings.Contains(string(body), `"error-tag":"malformed-message"`) {
					t.Fatalf("status = %d, want 400 malformed-message: %s", resp.StatusCode, body)
				}
				if got, ok := srv.DatastoreResource(DatastoreRunning, existingPath); !ok || string(got) != original {
					t.Errorf("rejected write changed the resource to %q", got)
				}
				if got, ok := srv.DatastoreResource(DatastoreRunning, "example:new"); ok {
					t.Errorf("rejected write stored %q", got)
				}
			})
		}
	}
}
