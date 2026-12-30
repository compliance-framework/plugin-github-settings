package internal

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-github/v93/github"
	"github.com/hashicorp/go-hclog"
	"github.com/open-policy-agent/opa/v1/rego"
)

func testGithubClient(t *testing.T, handler http.Handler) (*github.Client, func()) {
	t.Helper()

	server := httptest.NewServer(handler)
	baseURL := server.URL + "/"
	client, err := github.NewClient(
		github.WithHTTPClient(server.Client()),
		github.WithURLs(&baseURL, nil),
	)
	if err != nil {
		t.Fatalf("creating GitHub client: %v", err)
	}

	return client, server.Close
}

// ownerSees is the organization with the settings that GitHub shows only to its owners.
const ownerSees = `{"login":"acme","default_repository_permission":"read","members_can_create_repositories":false,"two_factor_requirement_enabled":true,"web_commit_signoff_required":true}`

// GitHub answers 200 without the settings that a credential may not see. The run has to end with an error that names them,
// because the policies that read them skip, and all that was collected is still sent.
func TestFetchDataReportsSettingsThatGitHubLeavesOut(t *testing.T) {
	all := []string{"default_repository_permission", "members_can_create_repositories", "two_factor_requirement_enabled", "web_commit_signoff_required"}
	for name, tt := range map[string]struct {
		organization string
		missing      []string
	}{
		"owner":     {ownerSees, nil},
		"not owner": {`{"login":"acme"}`, all},
		"null":      {strings.Replace(ownerSees, `"two_factor_requirement_enabled":true`, `"two_factor_requirement_enabled":null`, 1), []string{"two_factor_requirement_enabled"}},
	} {
		t.Run(name, func(t *testing.T) {
			client, cleanup := testGithubClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/orgs/acme":
					_, _ = w.Write([]byte(tt.organization))
				case "/graphql":
					_, _ = w.Write([]byte(`{"data":{"organization":{"samlIdentityProvider":null}}}`))
				default:
					_, _ = w.Write([]byte(`[]`))
				}
			}))
			defer cleanup()

			data, _, err := NewDataFetcher(hclog.NewNullLogger(), client).FetchData(context.Background(), "acme", CollectOptions{})
			if data == nil || data.Teams == nil || data.SSO == nil {
				t.Fatalf("data = %+v, want all that could be read", data)
			}
			if (err != nil) != (len(tt.missing) > 0) {
				t.Fatalf("error = %v, want one for %v", err, tt.missing)
			}
			for _, setting := range all {
				if named := err != nil && strings.Contains(err.Error(), setting); named != slices.Contains(tt.missing, setting) {
					t.Errorf("error = %v, want it to name %v and no other setting", err, tt.missing)
				}
			}
		})
	}
}

func TestFetchDataReturnsErrorWhenOrganizationFetchFails(t *testing.T) {
	client, cleanup := testGithubClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "organization unavailable", http.StatusInternalServerError)
	}))
	defer cleanup()

	fetcher := NewDataFetcher(hclog.NewNullLogger(), client)
	data, steps, err := fetcher.FetchData(context.Background(), "acme", CollectOptions{})
	if err == nil {
		t.Fatal("FetchData should return an error when the required organization endpoint fails")
	}
	if data != nil {
		t.Fatalf("data = %#v, want nil", data)
	}
	if steps != nil {
		t.Fatalf("steps = %#v, want nil", steps)
	}
}

func TestFetchDataSkipsOptionalCollectionErrors(t *testing.T) {
	optionalRequests := make(map[string]int)
	client, cleanup := testGithubClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/orgs/acme":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(ownerSees))
		case "/orgs/acme/teams", "/orgs/acme/members", "/orgs/acme/code-security/configurations/defaults", "/graphql":
			optionalRequests[r.URL.Path]++
			http.Error(w, "optional data unavailable", http.StatusInternalServerError)
		default:
			t.Fatalf("unexpected request path %s", r.URL.Path)
		}
	}))
	defer cleanup()

	fetcher := NewDataFetcher(hclog.NewNullLogger(), client)
	data, steps, err := fetcher.FetchData(context.Background(), "acme", CollectOptions{IPAllowList: true})
	if err == nil {
		t.Fatal("FetchData should return accumulated errors when optional collections fail")
	}
	if data == nil {
		t.Fatal("data should be returned when only optional collection fails")
	}
	if data.Settings.GetLogin() != "acme" {
		t.Fatalf("organization login = %q, want acme", data.Settings.GetLogin())
	}
	if len(data.Teams) != 0 {
		t.Fatalf("len(Teams) = %d, want 0", len(data.Teams))
	}
	if len(data.Members) != 0 {
		t.Fatalf("len(Members) = %d, want 0", len(data.Members))
	}
	if data.SSO != nil {
		t.Fatalf("SSO = %#v, want nil", data.SSO)
	}
	if data.IPAllowList == nil {
		t.Fatal("IPAllowList pointer should be set")
	}
	if *data.IPAllowList != nil {
		t.Fatalf("IPAllowList = %#v, want nil slice for skipped collection", *data.IPAllowList)
	}
	if len(steps) == 0 {
		t.Fatal("steps should still describe the collection activity")
	}
	for path, want := range map[string]int{
		"/orgs/acme/teams":   1,
		"/orgs/acme/members": 1,
		"/orgs/acme/code-security/configurations/defaults": 1,
		"/graphql": 2, // SSO and IP allow-list
	} {
		if optionalRequests[path] != want {
			t.Fatalf("%s requests = %d, want %d", path, optionalRequests[path], want)
		}
	}
}

func TestFetchDataDoesNotCollectIPAllowListWhenDisabled(t *testing.T) {
	ipAllowListRequests := 0
	client, cleanup := testGithubClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/orgs/acme":
			_, _ = w.Write([]byte(ownerSees))
		case "/orgs/acme/teams", "/orgs/acme/members", "/orgs/acme/code-security/configurations/defaults":
			_, _ = w.Write([]byte(`[]`))
		case "/graphql":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("reading GraphQL request: %v", err)
			}
			if strings.Contains(string(body), "ipAllowListEntries") {
				ipAllowListRequests++
			}
			_, _ = w.Write([]byte(`{"data":{"organization":{"samlIdentityProvider":null}}}`))
		default:
			t.Fatalf("unexpected request path %s", r.URL.Path)
		}
	}))
	defer cleanup()

	fetcher := NewDataFetcher(hclog.NewNullLogger(), client)
	data, steps, err := fetcher.FetchData(context.Background(), "acme", CollectOptions{})
	if err != nil {
		t.Fatalf("FetchData returned error: %v", err)
	}
	if data.IPAllowList == nil {
		t.Fatal("IPAllowList pointer should be set")
	}
	if *data.IPAllowList != nil {
		t.Fatalf("IPAllowList = %#v, want nil slice when collection is disabled", *data.IPAllowList)
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		t.Fatalf("marshaling GithubData: %v", err)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(encoded, &payload); err != nil {
		t.Fatalf("unmarshaling GithubData: %v", err)
	}
	if value, ok := payload["ip_allow_list"]; !ok || value != nil {
		t.Fatalf("JSON ip_allow_list = %#v, present = %v, want present null", value, ok)
	}
	evaluation, err := rego.New(
		rego.Query("input.ip_allow_list"),
		rego.Input(data),
	).Eval(context.Background())
	if err != nil {
		t.Fatalf("evaluating OPA input: %v", err)
	}
	if len(evaluation) != 1 || len(evaluation[0].Expressions) != 1 {
		t.Fatalf("OPA evaluation = %#v, want one null expression", evaluation)
	}
	if evaluation[0].Expressions[0].Value != nil {
		t.Fatalf("OPA input.ip_allow_list = %#v, want null", evaluation[0].Expressions[0].Value)
	}
	if ipAllowListRequests != 0 {
		t.Fatalf("IP allow-list requests = %d, want 0", ipAllowListRequests)
	}
	for _, step := range steps {
		if step.Title == "Get IP Allow-List" {
			t.Fatal("IP allow-list collection step should not be present when collection is disabled")
		}
	}
}

// collectPayload runs FetchData against a GitHub that answers the default security configurations and SAML
// identity provider requests as given, and returns the JSON that policies would read.
func collectPayload(t *testing.T, configsStatus int, configsBody string, graphqlStatus int, graphqlBody string) (map[string]interface{}, error) {
	t.Helper()

	client, cleanup := testGithubClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /orgs/acme":
			_, _ = w.Write([]byte(ownerSees))
		case "GET /orgs/acme/teams":
			_, _ = w.Write([]byte(`[{"slug":"platform"}]`))
		case "GET /orgs/acme/members":
			if r.URL.Query().Get("role") == "member" {
				_, _ = w.Write([]byte(`[{"id":2,"login":"member"}]`))
				return
			}
			_, _ = w.Write([]byte(`[{"id":1,"login":"owner"}]`))
		case "GET /orgs/acme/code-security/configurations/defaults":
			w.WriteHeader(configsStatus)
			_, _ = w.Write([]byte(configsBody))
		case "POST /graphql":
			var request struct {
				Query     string                 `json:"query"`
				Variables map[string]interface{} `json:"variables"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decoding GraphQL request: %v", err)
			}
			if !strings.Contains(request.Query, "samlIdentityProvider") || request.Variables["login"] != "acme" {
				t.Errorf("GraphQL request = %+v, want acme's samlIdentityProvider", request)
			}
			w.WriteHeader(graphqlStatus)
			_, _ = w.Write([]byte(graphqlBody))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer cleanup()

	data, _, fetchErr := NewDataFetcher(hclog.NewNullLogger(), client).FetchData(context.Background(), "acme", CollectOptions{})
	if data == nil {
		t.Fatalf("FetchData returned no data, error: %v", fetchErr)
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		t.Fatalf("marshaling GithubData: %v", err)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(encoded, &payload); err != nil {
		t.Fatalf("unmarshaling GithubData: %v", err)
	}
	for _, key := range []string{"teams", "members"} {
		if items, _ := payload[key].([]interface{}); len(items) != 1 {
			t.Errorf("JSON %s = %#v, want one item", key, payload[key])
		}
	}
	return payload, fetchErr
}

const noIdentityProvider = `{"data":{"organization":{"samlIdentityProvider":null}}}`

func TestFetchDataDefaultSecurityConfigs(t *testing.T) {
	// Shaped like the example response in GitHub's docs, with fewer fields.
	defaults := `[
		{"default_for_new_repos":"public","configuration":{"id":1325,"target_type":"organization","name":"octo-org recommended settings","description":"Public","dependabot_alerts":"enabled","secret_scanning":"enabled"}},
		{"default_for_new_repos":"private_and_internal","configuration":{"id":17,"target_type":"global","name":"GitHub recommended","description":"Private","dependabot_alerts":"not_set","secret_scanning":"disabled"}}
	]`
	tests := map[string]struct {
		status  int
		body    string
		want    string // JSON sent to policies; empty when the key must be absent
		wantErr bool
	}{
		"several defaults":  {status: http.StatusOK, body: defaults, want: defaults},
		"no defaults":       {status: http.StatusOK, body: `[]`, want: `[]`},
		"null is not sent":  {status: http.StatusOK, body: `null`, want: `[]`},
		"forbidden":         {status: http.StatusForbidden, body: `{"message":"Forbidden"}`, wantErr: true},
		"server error":      {status: http.StatusInternalServerError, body: `{"message":"Server Error"}`, wantErr: true},
		"undecodable reply": {status: http.StatusOK, body: `{"message":"not a list"}`, wantErr: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			payload, err := collectPayload(t, tt.status, tt.body, http.StatusOK, noIdentityProvider)
			if (err != nil) != tt.wantErr {
				t.Fatalf("FetchData error = %v, want error = %v", err, tt.wantErr)
			}
			if tt.wantErr && !strings.Contains(err.Error(), "default code security configurations") {
				t.Fatalf("FetchData error = %v, want it to name the default code security configurations", err)
			}
			got, present := payload["default_security_configs"]
			if tt.want == "" {
				if present {
					t.Fatalf("JSON default_security_configs = %#v, want the key absent", got)
				}
				return
			}
			var want interface{}
			if err := json.Unmarshal([]byte(tt.want), &want); err != nil {
				t.Fatalf("unmarshaling want: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("JSON default_security_configs = %#v, want %#v", got, want)
			}
		})
	}
}

func TestFetchDataTeams(t *testing.T) {
	type page struct {
		status int
		body   string
	}
	tests := map[string]struct {
		pages   []page   // each must be requested exactly once, in order; GitHub links to the next one
		want    []string // slugs sent to policies; nil when the key must be absent
		wantErr string
	}{
		"several pages": {
			pages: []page{{http.StatusOK, `[{"slug":"platform"}]`}, {http.StatusOK, `[{"slug":"security"}]`}},
			want:  []string{"platform", "security"},
		},
		"no teams": {
			pages: []page{{http.StatusOK, `[]`}},
			want:  []string{},
		},
		"forbidden": {
			pages:   []page{{http.StatusForbidden, `{"message":"Forbidden"}`}},
			wantErr: "403",
		},
		"server error on page 2": {
			pages:   []page{{http.StatusOK, `[{"slug":"platform"}]`}, {http.StatusInternalServerError, `{"message":"Server Error"}`}},
			wantErr: "500",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			requests := 0
			client, cleanup := testGithubClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/orgs/acme":
					_, _ = w.Write([]byte(ownerSees))
				case "/orgs/acme/teams":
					requests++
					wantPage := ""
					if requests > 1 {
						wantPage = strconv.Itoa(requests)
					}
					if got := r.URL.Query().Get("page"); requests > len(tt.pages) || got != wantPage {
						t.Errorf("unexpected teams request %d for page %q", requests, got)
						http.NotFound(w, r)
						return
					}
					if requests < len(tt.pages) {
						w.Header().Set("Link", fmt.Sprintf(`<https://api.github.com/orgs/acme/teams?page=%d>; rel="next"`, requests+1))
					}
					w.WriteHeader(tt.pages[requests-1].status)
					_, _ = w.Write([]byte(tt.pages[requests-1].body))
				case "/orgs/acme/members":
					if r.URL.Query().Get("role") == "member" {
						_, _ = w.Write([]byte(`[]`))
						return
					}
					_, _ = w.Write([]byte(`[{"id":1,"login":"owner"}]`))
				case "/orgs/acme/code-security/configurations/defaults":
					_, _ = w.Write([]byte(`[{"default_for_new_repos":"public"}]`))
				case "/graphql":
					_, _ = w.Write([]byte(noIdentityProvider))
				default:
					t.Errorf("unexpected request path %s", r.URL.Path)
				}
			}))
			defer cleanup()

			data, _, err := NewDataFetcher(hclog.NewNullLogger(), client).FetchData(context.Background(), "acme", CollectOptions{})
			if tt.wantErr == "" && err != nil {
				t.Fatalf("FetchData returned error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), "failed to fetch teams") || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("FetchData error = %v, want failed to fetch teams with %q", err, tt.wantErr)
			}
			if requests != len(tt.pages) {
				t.Errorf("teams requests = %d, want %d", requests, len(tt.pages))
			}

			encoded, err := json.Marshal(data)
			if err != nil {
				t.Fatalf("marshaling GithubData: %v", err)
			}
			var payload map[string]interface{}
			if err := json.Unmarshal(encoded, &payload); err != nil {
				t.Fatalf("unmarshaling GithubData: %v", err)
			}
			for _, key := range []string{"members", "default_security_configs"} {
				if items, _ := payload[key].([]interface{}); len(items) != 1 {
					t.Errorf("JSON %s = %#v, want one item", key, payload[key])
				}
			}
			teams, present := payload["teams"]
			if tt.want == nil {
				if present {
					t.Fatalf("JSON teams = %#v, want the key absent", teams)
				}
				return
			}
			items, ok := teams.([]interface{})
			if !ok {
				t.Fatalf("JSON teams = %#v, present = %v, want a list", teams, present)
			}
			got := make([]string, 0)
			for _, item := range items {
				team, _ := item.(map[string]interface{})
				slug, _ := team["slug"].(string)
				got = append(got, slug)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("JSON teams = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFetchDataVerifiesOwners(t *testing.T) {
	const (
		adminPage1 = "role=admin page= per_page=100"
		adminPage2 = "role=admin page=2 per_page=100"
		memberPage = "role=member page= per_page=100"

		ignoredFilter = "GitHub ignored the owner filter"
	)
	type page struct {
		status int // 200 when zero
		body   string
		more   bool // GitHub links to a next page
	}
	tests := map[string]struct {
		pages   map[string]page // by request; each must be requested exactly once, and nothing else
		want    []string        // logins sent to policies as members
		wantErr string
	}{
		"disjoint lists": {
			pages: map[string]page{
				adminPage1: {body: `[{"id":1,"login":"ada"},{"id":2,"login":"bob"}]`},
				memberPage: {body: `[{"id":3,"login":"cleo"}]`, more: true},
			},
			want: []string{"ada", "bob"},
		},
		"owners only": {
			pages: map[string]page{
				adminPage1: {body: `[{"id":1,"login":"ada"}]`},
				memberPage: {body: `[]`},
			},
			want: []string{"ada"},
		},
		"no admins": {
			pages: map[string]page{adminPage1: {body: `[]`}},
			want:  []string{},
		},
		"identical lists": {
			pages: map[string]page{
				adminPage1: {body: `[{"id":1,"login":"ada"},{"id":2,"login":"bob"}]`},
				memberPage: {body: `[{"id":1,"login":"ada"},{"id":2,"login":"bob"}]`},
			},
			want:    []string{},
			wantErr: ignoredFilter,
		},
		"overlap beyond the first admin page": {
			pages: map[string]page{
				adminPage1: {body: `[{"id":1,"login":"ada"}]`, more: true},
				adminPage2: {body: `[{"id":2,"login":"bob"}]`},
				memberPage: {body: `[{"id":3,"login":"cleo"},{"id":2,"login":"bob"}]`},
			},
			want:    []string{},
			wantErr: ignoredFilter,
		},
		"check forbidden": {
			pages: map[string]page{
				adminPage1: {body: `[{"id":1,"login":"ada"}]`},
				memberPage: {status: http.StatusForbidden, body: `{"message":"Forbidden"}`},
			},
			want:    []string{},
			wantErr: "403",
		},
		"check server error": {
			pages: map[string]page{
				adminPage1: {body: `[{"id":1,"login":"ada"}]`},
				memberPage: {status: http.StatusInternalServerError, body: `{"message":"Server Error"}`},
			},
			want:    []string{},
			wantErr: "500",
		},
		"incomplete admin list is not checked": {
			pages: map[string]page{
				adminPage1: {body: `[{"id":1,"login":"ada"}]`, more: true},
				adminPage2: {status: http.StatusInternalServerError, body: `{"message":"Server Error"}`},
			},
			want:    []string{"ada"},
			wantErr: "failed to fetch admin members",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			requests := make(map[string]int)
			client, cleanup := testGithubClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/orgs/acme":
					_, _ = w.Write([]byte(ownerSees))
				case "/orgs/acme/teams":
					_, _ = w.Write([]byte(`[{"slug":"platform"}]`))
				case "/orgs/acme/members":
					query := r.URL.Query()
					request := "role=" + query.Get("role") + " page=" + query.Get("page") + " per_page=" + query.Get("per_page")
					requests[request]++
					reply, ok := tt.pages[request]
					if !ok {
						t.Errorf("unexpected members request %s", request)
					}
					if reply.more {
						w.Header().Set("Link", `<https://api.github.com/orgs/acme/members?page=2>; rel="next"`)
					}
					if reply.status != 0 {
						w.WriteHeader(reply.status)
					}
					_, _ = w.Write([]byte(reply.body))
				case "/orgs/acme/code-security/configurations/defaults":
					_, _ = w.Write([]byte(`[{"default_for_new_repos":"public"}]`))
				case "/graphql":
					_, _ = w.Write([]byte(`{"data":{"organization":{"samlIdentityProvider":{"ssoUrl":"https://idp.example/sso"}}}}`))
				default:
					t.Errorf("unexpected request path %s", r.URL.Path)
				}
			}))
			defer cleanup()

			data, _, err := NewDataFetcher(hclog.NewNullLogger(), client).FetchData(context.Background(), "acme", CollectOptions{})
			if tt.wantErr == "" && err != nil {
				t.Fatalf("FetchData returned error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("FetchData error = %v, want it to contain %q", err, tt.wantErr)
			}
			for request := range tt.pages {
				if requests[request] != 1 {
					t.Errorf("members requests with %s = %d, want 1", request, requests[request])
				}
			}

			encoded, err := json.Marshal(data)
			if err != nil {
				t.Fatalf("marshaling GithubData: %v", err)
			}
			var payload struct {
				Settings map[string]interface{}   `json:"settings"`
				Teams    []map[string]interface{} `json:"teams"`
				Members  []struct {
					Login string `json:"login"`
				} `json:"members"`
				SSO                    OrgSSO                   `json:"sso"`
				DefaultSecurityConfigs []map[string]interface{} `json:"default_security_configs"`
			}
			if err := json.Unmarshal(encoded, &payload); err != nil {
				t.Fatalf("unmarshaling GithubData: %v", err)
			}
			if payload.Members == nil {
				t.Error("JSON members = null, want a list")
			}
			got := make([]string, 0)
			for _, member := range payload.Members {
				got = append(got, member.Login)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("JSON members = %v, want %v", got, tt.want)
			}
			if payload.Settings["login"] != "acme" || len(payload.Teams) != 1 || !payload.SSO.Enabled || len(payload.DefaultSecurityConfigs) != 1 {
				t.Errorf("JSON = %s, want the other data intact", encoded)
			}
		})
	}
}

func TestFetchDataSSO(t *testing.T) {
	disabled := map[string]interface{}{"enabled": false, "sso_url": "", "idp_issuer": ""}
	tests := map[string]struct {
		status  int
		body    string
		want    interface{} // exact JSON value, so a key that is not collected, such as "enforced", fails the test
		wantErr string
	}{
		"identity provider": {
			status: http.StatusOK,
			body:   `{"data":{"organization":{"samlIdentityProvider":{"ssoUrl":"https://idp.example/sso","issuer":"https://idp.example"}}}}`,
			want:   map[string]interface{}{"enabled": true, "sso_url": "https://idp.example/sso", "idp_issuer": "https://idp.example"},
		},
		"identity provider without issuer": {
			status: http.StatusOK,
			body:   `{"data":{"organization":{"samlIdentityProvider":{"ssoUrl":"https://idp.example/sso","issuer":null}}}}`,
			want:   map[string]interface{}{"enabled": true, "sso_url": "https://idp.example/sso", "idp_issuer": ""},
		},
		"no identity provider": {status: http.StatusOK, body: noIdentityProvider, want: disabled},
		"GraphQL errors": {
			status:  http.StatusOK,
			body:    `{"data":{"organization":{"samlIdentityProvider":null}},"errors":[{"type":"FORBIDDEN","message":"Resource not accessible"}]}`,
			wantErr: "Resource not accessible",
		},
		"null organization": {status: http.StatusOK, body: `{"data":{"organization":null}}`, wantErr: "no organization"},
		"null data":         {status: http.StatusOK, body: `{"data":null}`, wantErr: "no organization"},
		"not found":         {status: http.StatusNotFound, body: `{"message":"Not Found"}`, wantErr: "404"},
		"server error":      {status: http.StatusInternalServerError, body: `{"message":"Server Error"}`, wantErr: "500"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			payload, err := collectPayload(t, http.StatusOK, `[]`, tt.status, tt.body)
			if tt.wantErr == "" && err != nil {
				t.Fatalf("FetchData returned error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), "SSO configuration") || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("FetchData error = %v, want an SSO configuration error with %q", err, tt.wantErr)
			}
			got, present := payload["sso"]
			if !present || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("JSON sso = %#v, present = %v, want %#v", got, present, tt.want)
			}
		})
	}
}

func TestFetchIPAllowListUsesVariablesAndPaginates(t *testing.T) {
	page := 0
	var afterValues []interface{}
	client, cleanup := testGithubClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/graphql" {
			t.Fatalf("path = %s, want /graphql", r.URL.Path)
		}

		var request struct {
			Query     string                 `json:"query"`
			Variables map[string]interface{} `json:"variables"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatalf("decoding GraphQL request: %v", err)
		}
		if request.Variables["login"] != "acme" {
			t.Fatalf("login variable = %v, want acme", request.Variables["login"])
		}
		afterValues = append(afterValues, request.Variables["after"])

		w.Header().Set("Content-Type", "application/json")
		switch page {
		case 0:
			_, _ = w.Write([]byte(`{"data":{"organization":{"ipAllowListEntries":{"edges":[{"node":{"allowListValue":"192.0.2.0/24","isActive":true,"name":"office"}}],"pageInfo":{"hasNextPage":true,"endCursor":"cursor-1"}}}}}`))
		case 1:
			_, _ = w.Write([]byte(`{"data":{"organization":{"ipAllowListEntries":{"edges":[{"node":{"allowListValue":"198.51.100.0/24","isActive":false,"name":"vpn"}}],"pageInfo":{"hasNextPage":false,"endCursor":null}}}}}`))
		default:
			t.Fatalf("unexpected GraphQL page request %d", page)
		}
		page++
	}))
	defer cleanup()

	fetcher := NewDataFetcher(hclog.NewNullLogger(), client)
	entries, err := fetcher.fetchIPAllowList(context.Background(), "acme")
	if err != nil {
		t.Fatalf("fetchIPAllowList returned error: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("len(entries) = %d, want 2", len(entries))
	}
	if entries[0].AllowListValue != "192.0.2.0/24" || entries[1].AllowListValue != "198.51.100.0/24" {
		t.Fatalf("entries = %#v", entries)
	}
	if len(afterValues) != 2 {
		t.Fatalf("after values = %#v, want two requests", afterValues)
	}
	if afterValues[0] != nil {
		t.Fatalf("first after = %#v, want nil", afterValues[0])
	}
	if afterValues[1] != "cursor-1" {
		t.Fatalf("second after = %#v, want cursor-1", afterValues[1])
	}
}

func TestFetchIPAllowListErrorsWithoutEndCursor(t *testing.T) {
	client, cleanup := testGithubClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"organization":{"ipAllowListEntries":{"edges":[],"pageInfo":{"hasNextPage":true,"endCursor":null}}}}}`))
	}))
	defer cleanup()

	fetcher := NewDataFetcher(hclog.NewNullLogger(), client)
	_, err := fetcher.fetchIPAllowList(context.Background(), "acme")
	if err == nil {
		t.Fatal("fetchIPAllowList should error when a next page has no end cursor")
	}
}

func TestGraphQLPath(t *testing.T) {
	for restURL, want := range map[string]string{
		"https://api.github.com/":                  "/graphql",
		"https://github.example.com/api/v3/":       "/api/graphql",
		"https://proxy.example.com/github/api/v3/": "/github/api/graphql",
		"https://api.octocorp.ghe.com/":            "/graphql",
		"http://127.0.0.1:18090/":                  "/graphql",
	} {
		got, err := graphQLPath(restURL)
		if err != nil || got != want {
			t.Errorf("graphQLPath(%q) = %q, %v, want %q", restURL, got, err, want)
		}
	}
}

func TestFetchWebhooks(t *testing.T) {
	client, cleanup := testGithubClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/orgs/acme/hooks" {
			t.Errorf("unexpected request path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":1,"active":true,"config":{"url":"https://user:pw@hooks.example.com/x?token=made-up","insecure_ssl":"1","secret":"********"}}]`))
	}))
	defer cleanup()

	got, err := NewDataFetcher(hclog.NewNullLogger(), client).fetchWebhooks(context.Background(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	want := OrgWebhook{ID: 1, URL: "https://user:pw@hooks.example.com/x?token=made-up", Active: true, InsecureSSL: "1"}
	if len(got) != 1 || got[0] != want {
		t.Errorf("fetchWebhooks = %+v, want [%+v]", got, want)
	}
}
