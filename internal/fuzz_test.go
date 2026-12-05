package internal

import (
	"encoding/json"
	"testing"
)

// The four fields an Access Evaluation body carries, in the order the handler
// reads them. Seeds are the smallest body each validator accepts, so the
// corpus starts past the shape checks.
const seedSubject = `{"type":"user","id":"alice"}`
const seedAction = `{"name":"read"}`
const seedResource = `{"type":"doc","id":"report"}`

// FuzzBuildInput drives buildInput, the validator for an Access Evaluation
// request (Section 5). The four fields are split on the first three newlines so
// each one is fuzzed independently; a body with no newlines lands entirely in
// subject, which is still a valid shape to reject.
func FuzzBuildInput(f *testing.F) {
	f.Add(seedSubject, seedAction, seedResource, `{"ip":"10.0.0.1"}`)
	f.Add(seedSubject, seedAction, seedResource, "")
	f.Add(seedSubject, seedAction, seedResource, "null")
	f.Add(`{"type":"user"}`, seedAction, seedResource, "")
	f.Add(seedSubject, `{}`, seedResource, "")

	f.Fuzz(func(t *testing.T, subject, action, resource, ctx string) {
		input, errMsg := buildInput(
			json.RawMessage(subject),
			json.RawMessage(action),
			json.RawMessage(resource),
			json.RawMessage(ctx),
		)
		if errMsg != "" {
			// A rejection is a legitimate outcome and the input map is nil.
			if input != nil {
				t.Fatalf("rejected with %q but still returned an input map", errMsg)
			}
			return
		}
		assertInputShape(t, input, []string{"subject", "action", "resource"}, true)
	})
}

// FuzzBuildSearchInput drives buildSearchInput for each Search kind (Section
// 8). The kind is carried in the first field so one target covers all three;
// the search target omits an identifier the others require, so the kinds do
// not share a validator path.
func FuzzBuildSearchInput(f *testing.F) {
	for _, kind := range []string{"subject", "resource", "action"} {
		f.Add(kind, seedSubject, seedAction, seedResource, "")
	}
	f.Add("resource", `{"type":"user"}`, seedAction, seedResource, `{}`)
	f.Add("action", seedSubject, `{"name":"read"}`, `{"type":"doc"}`, "")
	f.Add("subject", seedSubject, seedAction, seedResource, "null")
	f.Add("", seedSubject, seedAction, seedResource, "")

	f.Fuzz(func(t *testing.T, kindName, subject, action, resource, ctx string) {
		kind, ok := parseSearchKind(kindName)
		if !ok {
			return
		}
		input, errMsg := buildSearchInput(
			kind,
			json.RawMessage(subject),
			json.RawMessage(action),
			json.RawMessage(resource),
			json.RawMessage(ctx),
		)
		if errMsg != "" {
			if input != nil {
				t.Fatalf("rejected with %q but still returned an input map", errMsg)
			}
			return
		}
		assertInputShape(t, input, []string{"subject"}, false)
	})
}

// FuzzDecodePageToken drives the client's opaque page.token: base64, then JSON,
// then the field checks. A token that decodes must round-trip through
// encodePageToken, and its offset is a position in a result set so a negative
// one would index backwards.
func FuzzDecodePageToken(f *testing.F) {
	f.Add(encodePageToken(pageToken{Offset: 0, Hash: "abc"}))
	f.Add(encodePageToken(pageToken{Offset: 100, Hash: ""}))
	f.Add("")
	f.Add("not base64!")
	f.Add("e30") // "{}"

	f.Fuzz(func(t *testing.T, s string) {
		token, err := decodePageToken(s)
		if err != nil {
			return
		}
		if token.Offset < 0 {
			t.Fatalf("decoded a negative offset %d", token.Offset)
		}
		if again, err := decodePageToken(encodePageToken(token)); err != nil {
			t.Fatalf("re-encoding %+v did not round-trip: %v", token, err)
		} else if again != token {
			t.Fatalf("round-trip changed the token: %+v != %+v", again, token)
		}
	})
}

// assertInputShape checks the members buildInput promises: the named entities
// are objects whose documented fields are strings, and context is an object or
// absent.
func assertInputShape(t *testing.T, input map[string]any, entities []string, requireAction bool) {
	t.Helper()
	for _, name := range entities {
		entity, ok := input[name].(map[string]any)
		if !ok {
			t.Fatalf("%s is %T, want an object", name, input[name])
		}
		for _, field := range []string{"type", "id"} {
			if v, present := entity[field]; present {
				if _, ok := v.(string); !ok {
					t.Fatalf("%s.%s is %T, want a string", name, field, v)
				}
			}
		}
		if name == "action" {
			if v, present := entity["name"]; present {
				if _, ok := v.(string); !ok {
					t.Fatalf("action.name is %T, want a string", v)
				}
			}
		}
	}
	if requireAction {
		if _, ok := input["action"].(map[string]any); !ok {
			t.Fatalf("action is %T, want an object", input["action"])
		}
	}
	if ctx, present := input["context"]; present {
		if _, ok := ctx.(map[string]any); !ok {
			t.Fatalf("context is %T, want an object or absent", ctx)
		}
	}
}

// parseSearchKind maps the seed field back to the enum the handler uses.
func parseSearchKind(name string) (searchKind, bool) {
	switch name {
	case "subject":
		return searchSubject, true
	case "resource":
		return searchResource, true
	case "action":
		return searchAction, true
	}
	return 0, false
}
