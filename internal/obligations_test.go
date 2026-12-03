package internal

import (
	"encoding/json"
	"testing"
)

// obligationOutcomeModule permits alice and returns, as the Decision context,
// whatever obligations the request asks it to emit, together with the
// negotiated set the policy saw and a reason that must survive the outcome
// rule.
const obligationOutcomeModule = `
	package authzen
	default allow = false
	allow if input.subject.id == "alice"
	out := {
		"obligations": input.context.emit,
		"reason": "policy",
		"seen": object.get(input.context, "supported_obligations", "absent"),
	} if input.context.emit
`

func testOutcomePlugin(tb testing.TB, advertised ...string) *AuthZenPlugin {
	tb.Helper()
	p := testPlugin(tb, obligationOutcomeModule)
	p.cfg.DecisionContext = "out"
	p.cfg.SupportedObligations = advertised
	return p
}

type outcomeContext struct {
	Obligations *json.RawMessage `json:"obligations"`
	Reason      string           `json:"reason"`
	Seen        json.RawMessage  `json:"seen"`
}

func decodeOutcome(t *testing.T, raw json.RawMessage) outcomeContext {
	t.Helper()
	var c outcomeContext
	if raw == nil {
		t.Fatal("expected a decision context, got none")
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("decision context has unexpected shape: %v (%s)", err, raw)
	}
	return c
}

func obligationTypes(t *testing.T, c outcomeContext) []string {
	t.Helper()
	if c.Obligations == nil {
		return nil
	}
	var list []struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(*c.Obligations, &list); err != nil {
		t.Fatalf("obligations has unexpected shape: %v (%s)", err, *c.Obligations)
	}
	types := make([]string, 0, len(list))
	for _, o := range list {
		types = append(types, o.Type)
	}
	return types
}

func TestObligationOutcome(t *testing.T) {
	for name, tc := range map[string]struct {
		advertised []string
		context    string
		// want* describe the response.
		wantDecision bool
		wantTypes    []string // nil: no obligations member
		wantSeen     string
	}{
		"non-adopter loses a required obligation and the permit": {
			advertised:   []string{"step-up"},
			context:      `{"supported_obligations": ["step-up"], "emit": [{"id": "1", "type": "step-up"}]}`,
			wantDecision: false,
			wantSeen:     `["step-up"]`,
		},
		"non-adopter with an empty obligations array keeps the permit": {
			advertised:   []string{"step-up"},
			context:      `{"emit": []}`,
			wantDecision: true,
			wantSeen:     `"absent"`,
		},
		"non-adopter listing another extension has not adopted": {
			advertised:   []string{"step-up"},
			context:      `{"supported_mandatory_extensions": ["other"], "supported_obligations": ["step-up"], "emit": [{"id": "1", "type": "step-up"}]}`,
			wantDecision: false,
			wantSeen:     `["step-up"]`,
		},
		"malformed opt-in is no opt-in": {
			advertised:   []string{"step-up"},
			context:      `{"supported_mandatory_extensions": "obligations", "supported_obligations": ["step-up"], "emit": [{"id": "1", "type": "step-up"}]}`,
			wantDecision: false,
			wantSeen:     `["step-up"]`,
		},
		"empty obligations array is dropped for an adopter too": {
			advertised:   []string{"step-up"},
			context:      `{"supported_mandatory_extensions": ["obligations"], "supported_obligations": ["step-up"], "emit": []}`,
			wantDecision: true,
			wantSeen:     `["step-up"]`,
		},
		"null obligations member is not deliverable": {
			advertised:   []string{"step-up"},
			context:      `{"supported_mandatory_extensions": ["obligations"], "supported_obligations": ["step-up"], "emit": null}`,
			wantDecision: false,
			wantSeen:     `["step-up"]`,
		},
		"adopter receives listed obligations with the permit": {
			advertised:   []string{"step-up", "notification"},
			context:      `{"supported_mandatory_extensions": ["obligations"], "supported_obligations": ["step-up", "notification"], "emit": [{"id": "1", "type": "step-up"}, {"id": "2", "type": "notification"}]}`,
			wantDecision: true,
			wantTypes:    []string{"step-up", "notification"},
			wantSeen:     `["step-up","notification"]`,
		},
		"adopter gets a deny carrying only listed types": {
			advertised:   []string{"step-up", "notification"},
			context:      `{"supported_mandatory_extensions": ["obligations"], "supported_obligations": ["notification"], "emit": [{"id": "1", "type": "step-up"}, {"id": "2", "type": "notification"}]}`,
			wantDecision: false,
			wantTypes:    []string{"notification"},
			wantSeen:     `["notification"]`,
		},
		"adopter listing an unadvertised type cannot receive it": {
			advertised:   []string{"step-up"},
			context:      `{"supported_mandatory_extensions": ["obligations"], "supported_obligations": ["custom"], "emit": [{"id": "1", "type": "custom"}]}`,
			wantDecision: false,
			wantSeen:     `[]`,
		},
		"adopter omitting supported_obligations declared an empty set": {
			advertised:   []string{"step-up"},
			context:      `{"supported_mandatory_extensions": ["obligations"], "emit": [{"id": "1", "type": "step-up"}]}`,
			wantDecision: false,
			wantSeen:     `[]`,
		},
		"obligation without a string type is not deliverable": {
			advertised:   []string{"step-up"},
			context:      `{"supported_mandatory_extensions": ["obligations"], "supported_obligations": ["step-up"], "emit": [{"id": "1", "type": "step-up"}, "step-up", {"id": "3"}]}`,
			wantDecision: false,
			wantTypes:    []string{"step-up"},
			wantSeen:     `["step-up"]`,
		},
		"non-array obligations member is not deliverable": {
			advertised:   []string{"step-up"},
			context:      `{"supported_mandatory_extensions": ["obligations"], "supported_obligations": ["step-up"], "emit": {"type": "step-up"}}`,
			wantDecision: false,
			wantSeen:     `["step-up"]`,
		},
		"unconfigured PDP returns the policy context as written": {
			context:      `{"emit": [{"id": "1", "type": "step-up"}]}`,
			wantDecision: true,
			wantTypes:    []string{"step-up"},
			wantSeen:     `"absent"`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := testOutcomePlugin(t, tc.advertised...)
			w := postEvaluation(p, obligationBody(tc.context))
			if w.Code != 200 {
				t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
			}
			var resp evaluationResponse
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if resp.Decision != tc.wantDecision {
				t.Errorf("decision = %v, want %v (context %s)", resp.Decision, tc.wantDecision, resp.Context)
			}
			c := decodeOutcome(t, resp.Context)
			if c.Reason != "policy" {
				t.Errorf("other context members must survive, got %s", resp.Context)
			}
			if string(c.Seen) != tc.wantSeen {
				t.Errorf("policy saw supported_obligations %s, want %s", c.Seen, tc.wantSeen)
			}
			got := obligationTypes(t, c)
			if tc.wantTypes == nil {
				if c.Obligations != nil {
					t.Errorf("expected no obligations member, got %s", *c.Obligations)
				}
				return
			}
			if len(got) != len(tc.wantTypes) {
				t.Fatalf("obligation types = %v, want %v", got, tc.wantTypes)
			}
			for i := range got {
				if got[i] != tc.wantTypes[i] {
					t.Fatalf("obligation types = %v, want %v", got, tc.wantTypes)
				}
			}
		})
	}
}

func TestObligationOutcomeInBatch(t *testing.T) {
	const adopter = `"supported_mandatory_extensions": ["obligations"], "supported_obligations": ["step-up"]`
	const stepUp = `"emit": [{"id": "1", "type": "step-up"}]`

	t.Run("applied per evaluation", func(t *testing.T) {
		// A per-evaluation context replaces the top-level one, so the second
		// evaluation carries no opt-in.
		p := testOutcomePlugin(t, "step-up")
		w := postEvaluations(p, `{
			"subject": {"type": "user", "id": "alice"},
			"resource": {"type": "doc", "id": "1"},
			"action": {"name": "read"},
			"context": {`+adopter+`, `+stepUp+`},
			"evaluations": [{}, {"context": {`+stepUp+`}}]
		}`)
		resp := decodeBatchResp(t, w)
		if len(resp.Evaluations) != 2 {
			t.Fatalf("expected 2 results, got %d", len(resp.Evaluations))
		}
		first, second := resp.Evaluations[0], resp.Evaluations[1]
		if !first.Decision || len(obligationTypes(t, decodeOutcome(t, first.Context))) != 1 {
			t.Errorf("adopting evaluation: want a permit with its obligation, got %v %s", first.Decision, first.Context)
		}
		if second.Decision || decodeOutcome(t, second.Context).Obligations != nil {
			t.Errorf("non-adopting evaluation: want a plain deny, got %v %s", second.Decision, second.Context)
		}
	})

	t.Run("permit_on_first_permit keeps the obligations", func(t *testing.T) {
		p := testOutcomePlugin(t, "step-up")
		w := postEvaluations(p, `{
			"subject": {"type": "user", "id": "alice"},
			"resource": {"type": "doc", "id": "1"},
			"action": {"name": "read"},
			"context": {`+adopter+`, `+stepUp+`},
			"evaluations": [{}, {}],
			"options": {"evaluations_semantic": "permit_on_first_permit"}
		}`)
		resp := decodeBatchResp(t, w)
		if len(resp.Evaluations) != 1 {
			t.Fatalf("expected the batch to stop at the first permit, got %d results", len(resp.Evaluations))
		}
		r := resp.Evaluations[0]
		c := decodeOutcome(t, r.Context)
		if !r.Decision || c.Reason != "permit_on_first_permit" {
			t.Fatalf("want the short-circuit permit, got %v %s", r.Decision, r.Context)
		}
		if got := obligationTypes(t, c); len(got) != 1 || got[0] != "step-up" {
			t.Errorf("the permit holds only with its obligations, got %s", r.Context)
		}
	})

	t.Run("deny_on_first_deny keeps the obligations the PEP listed", func(t *testing.T) {
		p := testOutcomePlugin(t, "step-up", "notification")
		w := postEvaluations(p, `{
			"subject": {"type": "user", "id": "alice"},
			"resource": {"type": "doc", "id": "1"},
			"action": {"name": "read"},
			"context": {"supported_mandatory_extensions": ["obligations"], "supported_obligations": ["notification"], "emit": [{"id": "1", "type": "step-up"}, {"id": "2", "type": "notification"}]},
			"evaluations": [{}, {}],
			"options": {"evaluations_semantic": "deny_on_first_deny"}
		}`)
		resp := decodeBatchResp(t, w)
		if len(resp.Evaluations) != 1 {
			t.Fatalf("expected the batch to stop at the first deny, got %d results", len(resp.Evaluations))
		}
		r := resp.Evaluations[0]
		c := decodeOutcome(t, r.Context)
		if r.Decision || c.Reason != "deny_on_first_deny" {
			t.Fatalf("want the short-circuit deny, got %v %s", r.Decision, r.Context)
		}
		if got := obligationTypes(t, c); len(got) != 1 || got[0] != "notification" {
			t.Errorf("the listed obligation must ride with the deny, got %s", r.Context)
		}
	})

	t.Run("a withdrawn permit ends deny_on_first_deny", func(t *testing.T) {
		p := testOutcomePlugin(t, "step-up")
		w := postEvaluations(p, `{
			"subject": {"type": "user", "id": "alice"},
			"resource": {"type": "doc", "id": "1"},
			"action": {"name": "read"},
			"context": {`+stepUp+`},
			"evaluations": [{}, {}],
			"options": {"evaluations_semantic": "deny_on_first_deny"}
		}`)
		resp := decodeBatchResp(t, w)
		if len(resp.Evaluations) != 1 {
			t.Fatalf("expected the batch to stop at the first deny, got %d results", len(resp.Evaluations))
		}
		r := resp.Evaluations[0]
		c := decodeOutcome(t, r.Context)
		if r.Decision || c.Reason != "deny_on_first_deny" || c.Obligations != nil {
			t.Errorf("want a plain short-circuit deny, got %v %s", r.Decision, r.Context)
		}
	})
}

// obligationSearchResultModule returns three resources: one with no context,
// one whose own context carries the obligations the request asks for, and one
// whose context carries only a reason.
const obligationSearchResultModule = `
	package authzen
	resource_search contains {"type": "doc", "id": "plain"}
	resource_search contains {"type": "doc", "id": "guarded", "context": {"obligations": input.context.emit, "note": "n"}}
	resource_search contains {"type": "doc", "id": "noted", "context": {"note": "n"}}
`

func TestObligationOutcomeInSearch(t *testing.T) {
	for name, tc := range map[string]struct {
		advertised []string
		context    string
		wantIDs    []string
		// wantGuarded is the context the "guarded" result must carry, if kept.
		wantGuarded string
	}{
		"non-adopter loses the result that needs an obligation": {
			advertised: []string{"step-up"},
			context:    `{"supported_obligations": ["step-up"], "emit": [{"id": "1", "type": "step-up"}]}`,
			wantIDs:    []string{"noted", "plain"},
		},
		"adopter keeps it with its obligation": {
			advertised:  []string{"step-up"},
			context:     `{"supported_mandatory_extensions": ["obligations"], "supported_obligations": ["step-up"], "emit": [{"id": "1", "type": "step-up"}]}`,
			wantIDs:     []string{"guarded", "noted", "plain"},
			wantGuarded: `{"note":"n","obligations":[{"id":"1","type":"step-up"}]}`,
		},
		"adopter loses it for an unlisted type": {
			advertised: []string{"step-up", "notification"},
			context:    `{"supported_mandatory_extensions": ["obligations"], "supported_obligations": ["notification"], "emit": [{"id": "1", "type": "step-up"}]}`,
			wantIDs:    []string{"noted", "plain"},
		},
		"empty obligations array is dropped": {
			advertised:  []string{"step-up"},
			context:     `{"emit": []}`,
			wantIDs:     []string{"guarded", "noted", "plain"},
			wantGuarded: `{"note":"n"}`,
		},
		"unconfigured PDP returns results as the policy wrote them": {
			context:     `{"emit": [{"id": "1", "type": "step-up"}]}`,
			wantIDs:     []string{"guarded", "noted", "plain"},
			wantGuarded: `{"note":"n","obligations":[{"id":"1","type":"step-up"}]}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := testSearchPlugin(t, obligationSearchResultModule)
			p.cfg.SupportedObligations = tc.advertised
			w := doSearch(t, p, "/access/v1/search/resource", `{
				"subject": {"type": "user", "id": "alice"},
				"action": {"name": "read"},
				"resource": {"type": "doc"},
				"context": `+tc.context+`
			}`)
			if w.Code != 200 {
				t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
			}
			var resp struct {
				Results []struct {
					ID      string          `json:"id"`
					Context json.RawMessage `json:"context"`
				} `json:"results"`
				Page struct {
					Total int `json:"total"`
				} `json:"page"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			ids := make([]string, 0, len(resp.Results))
			for _, r := range resp.Results {
				ids = append(ids, r.ID)
				if r.ID == "guarded" && string(r.Context) != tc.wantGuarded {
					t.Errorf("guarded context = %s, want %s", r.Context, tc.wantGuarded)
				}
			}
			if len(ids) != len(tc.wantIDs) || resp.Page.Total != len(tc.wantIDs) {
				t.Fatalf("results = %v (total %d), want %v", ids, resp.Page.Total, tc.wantIDs)
			}
			for i := range ids {
				if ids[i] != tc.wantIDs[i] {
					t.Fatalf("results = %v, want %v", ids, tc.wantIDs)
				}
			}
		})
	}
}
