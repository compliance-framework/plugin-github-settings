// Package integration runs the plugin against the emulator in emulator/, with the harness's proxy between them. Each test
// also fails when a request or an answer breaks GitHub's specification, or when a request does not go to base_url.
package integration

import (
	"fmt"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/kit/kittest"

	emulator "github.com/compliance-framework/plugin-github-settings/emulator"
	"github.com/compliance-framework/plugin-github-settings/integration/plugintest"
)

var program string

func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "plugin")
		if err == nil {
			defer func() { _ = os.RemoveAll(dir) }()
			program, err = plugintest.Build(dir) // before Trap, which would keep go from downloading modules
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		kittest.Trap()
		return m.Run()
	}())
}

func start(t *testing.T, scenario string) *kittest.Env {
	return kittest.Start(t, emulator.Contract, emulator.Register, kittest.Scenario(scenario))
}

func withToken(env *kittest.Env, token string) map[string]string {
	return map[string]string{
		"base_url": env.URL, "organization": plugintest.Organization, "token": token, "collect_ip_allow_list": "true",
		"collect_webhooks": "true",
	}
}

// names gives one field of every object in a list, sorted.
func names(t *testing.T, list any, field string) []string {
	t.Helper()
	items, ok := list.([]any)
	if !ok {
		t.Fatalf("got %T, want a list", list)
	}
	out := []string{}
	for _, item := range items {
		value := item.(map[string]any)[field]
		if id, ok := value.(float64); ok {
			value = strconv.FormatFloat(id, 'f', -1, 64) // JSON's number, which %v would write as 1.1e+09
		}
		out = append(out, fmt.Sprint(value))
	}
	slices.Sort(out)
	return out
}

// held gives one field of the organization's objects in the emulator that keep says yes to, sorted.
func held(env *kittest.Env, resource, field string, keep func(map[string]any) bool) []string {
	out := []string{}
	for key, object := range env.State()[resource] {
		if strings.HasPrefix(key, plugintest.Organization+"/") && (keep == nil || keep(object)) {
			out = append(out, fmt.Sprint(object[field]))
		}
	}
	slices.Sort(out)
	return out
}

func equal(t *testing.T, what string, got, want []string) {
	t.Helper()
	if len(want) == 0 {
		t.Fatalf("%s: the emulator has none, so this shows nothing", what)
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s: the plugin sent %d, the emulator has %d\n got %v\nwant %v", what, len(got), len(want), got, want)
	}
}

func isOwner(m map[string]any) bool { return m["role"] == "admin" }

// The policies get everything that the organization has, also what is not on the first page.
func TestEverythingIsCollected(t *testing.T) {
	for _, scenario := range []string{"baseline", "many"} {
		t.Run(scenario, func(t *testing.T) {
			env := start(t, scenario)
			got := plugintest.Run(t, program, withToken(env, env.Creds.Token))
			if got.Err != nil {
				t.Fatal(got.Err)
			}

			settings := got.Input["settings"].(map[string]any)
			for _, name := range []string{
				"login", "default_repository_permission", "members_can_create_repositories", "two_factor_requirement_enabled",
				"web_commit_signoff_required", "public_repos", "public_gists",
			} {
				want := env.State()["organization"][plugintest.Organization][name]
				if value, ok := settings[name]; !ok || fmt.Sprint(value) != fmt.Sprint(want) {
					t.Errorf("settings.%s = %v, want %v", name, value, want)
				}
			}
			equal(t, "members", names(t, got.Input["members"], "login"), held(env, "member", "login", isOwner))
			equal(t, "teams", names(t, got.Input["teams"], "slug"), held(env, "team", "slug", nil))
			equal(t, "ip_allow_list", names(t, got.Input["ip_allow_list"], "allow_list_value"), held(env, "allowed", "allowListValue", nil))

			equal(t, "webhooks", names(t, got.Input["webhooks"], "id"), held(env, "webhook", "id", nil))
			for _, address := range names(t, got.Input["webhooks"], "url") {
				if u, err := url.Parse(address); err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" {
					t.Errorf("the address %q is more than a scheme and a host", address)
				}
			}

			configs := got.Input["default_security_configs"].([]any)
			if len(configs) != 1 {
				t.Fatalf("got %d default security configurations, want 1", len(configs))
			}
			config := configs[0].(map[string]any)
			if name := config["configuration"].(map[string]any)["name"]; config["default_for_new_repos"] != "all" || name != "Secure by default" {
				t.Errorf("the default security configuration is %v for %v", name, config["default_for_new_repos"])
			}

			sso := got.Input["sso"].(map[string]any)
			if sso["enabled"] != true || sso["sso_url"] != "https://idp.example.com/sso" || sso["idp_issuer"] != "https://idp.example.com" {
				t.Errorf("sso = %v", sso)
			}
		})
	}
}

// A GitHub App gets its token from base_url too, and collects the same.
func TestGitHubApp(t *testing.T) {
	env := start(t, "baseline")
	got := plugintest.Run(t, program, map[string]string{
		"base_url": env.URL, "organization": plugintest.Organization,
		"app_id": strconv.FormatInt(env.Creds.App.ID, 10), "installation_id": strconv.FormatInt(env.Creds.App.InstallationID, 10),
		"private_key_file": env.Creds.KeyFile,
	})
	if got.Err != nil {
		t.Fatal(got.Err)
	}
	equal(t, "members", names(t, got.Input["members"], "login"), held(env, "member", "login", isOwner))
	equal(t, "teams", names(t, got.Input["teams"], "slug"), held(env, "team", "slug", nil))
	exchanged := false
	for _, r := range env.Transcript() {
		exchanged = exchanged || r.Op == "apps/create-installation-access-token"
	}
	if !exchanged {
		t.Error("the plugin did not ask for an installation token")
	}
}

// What could not be read is left out or null, and never looks like an organization that has none of it. Everything else is
// sent, and the run ends with an error.
func TestWhatCannotBeRead(t *testing.T) {
	for _, tc := range []struct {
		scenario string
		limited  bool     // sign in with the scenario's own credential
		refused  []string // operations whose last answer is a refusal
		absent   []string
		null     []string
		empty    []string
		present  []string
		err      string
	}{
		{scenario: "no-members", limited: true, absent: []string{"teams"}, empty: []string{"members"},
			present: []string{"settings", "sso", "ip_allow_list", "default_security_configs"}, err: "failed to verify admin members"},
		{scenario: "not-an-owner", limited: true, refused: []string{"Query.organization"}, absent: []string{"default_security_configs"},
			null: []string{"sso", "ip_allow_list"}, present: []string{"settings", "teams", "members"}, err: "failed to fetch SSO configuration"},
		{scenario: "not-an-owner", limited: true, refused: []string{"Query.organization"}, present: []string{"settings"}, err: "GitHub left out default_repository_permission, members_can_create_repositories, two_factor_requirement_enabled, web_commit_signoff_required"},
		{scenario: "teams-page-2-fails", absent: []string{"teams"},
			present: []string{"settings", "members", "sso", "ip_allow_list", "default_security_configs"}, err: "failed to fetch teams"},
		{scenario: "members-fail", empty: []string{"members"},
			present: []string{"settings", "teams", "sso", "ip_allow_list", "default_security_configs"}, err: "failed to fetch admin members"},
		{scenario: "webhooks-page-2-fails", absent: []string{"webhooks"},
			present: []string{"settings", "teams", "members", "sso", "ip_allow_list", "default_security_configs"}, err: "failed to fetch webhooks"},
		{scenario: "graphql-error", null: []string{"sso", "ip_allow_list"},
			present: []string{"settings", "teams", "members", "default_security_configs"}, err: "failed to fetch SSO configuration"},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			env := start(t, tc.scenario)
			env.Refused(tc.refused...)
			token := env.Creds.Token
			if tc.limited {
				token = env.Creds.Actors["limited"]
			}
			got := plugintest.Run(t, program, withToken(env, token))
			if got.Err == nil || !strings.Contains(got.Err.Error(), tc.err) {
				t.Errorf("the plugin ended with %v, want an error with %q", got.Err, tc.err)
			}
			for _, key := range tc.absent {
				if value, ok := got.Input[key]; ok {
					t.Errorf("%s was sent: %v", key, value)
				}
			}
			for _, key := range tc.null {
				if value, ok := got.Input[key]; !ok || value != nil {
					t.Errorf("%s = %v (sent: %t), want null", key, value, ok)
				}
			}
			for _, key := range tc.empty {
				if list, ok := got.Input[key].([]any); !ok || len(list) != 0 {
					t.Errorf("%s = %v, want an empty list", key, got.Input[key])
				}
			}
			for _, key := range tc.present {
				if list, ok := got.Input[key].([]any); got.Input[key] == nil || ok && len(list) == 0 {
					t.Errorf("%s = %v, and nothing kept the plugin from reading it", key, got.Input[key])
				}
			}
		})
	}
}

// Without the organization there is nothing to report on.
func TestNoEvidenceWithoutTheOrganization(t *testing.T) {
	env := start(t, "token-revoked")
	env.Refused("orgs/get")
	got := plugintest.Run(t, program, withToken(env, env.Creds.Token))
	if got.Err == nil || len(got.Evidence) != 0 {
		t.Errorf("the plugin ended with %v and %d pieces of evidence, want an error and none", got.Err, len(got.Evidence))
	}
}

// Two runs write to the same evidence streams.
func TestTheEvidenceKeepsItsIds(t *testing.T) {
	env := start(t, "baseline")
	first := plugintest.Run(t, program, withToken(env, env.Creds.Token))
	second := plugintest.Run(t, program, withToken(env, env.Creds.Token))
	if len(first.Evidence) == 0 || !slices.Equal(first.Evidence, second.Evidence) {
		t.Errorf("the ids of the evidence are %v, and then %v", first.Evidence, second.Evidence)
	}
}
