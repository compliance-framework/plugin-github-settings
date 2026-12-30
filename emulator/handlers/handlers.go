// Package handlers answers the operations that plugin-github-settings needs.
package handlers

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/kit/gql"
)

// ownerOnly are the settings that GitHub leaves out of orgs/get for a credential that is not an owner's.
var ownerOnly = []string{
	"default_repository_permission", "members_can_create_repositories", "two_factor_requirement_enabled",
	"web_commit_signoff_required", "billing_email", "plan",
}

func Register(s *kit.Server) {
	s.Handle("orgs/get", getOrganization)
	s.Handle("orgs/list-members", listMembers)
	s.Handle("teams/list", listTeams)
	s.Handle("code-security/get-default-configurations", defaultConfigurations)
	s.Handle("orgs/list-webhooks", listWebhooks)
	s.Field("Query.organization", organization)
	s.Field("Organization.ipAllowListEntries", ipAllowListEntries)
	s.Field("Organization.samlIdentityProvider", samlIdentityProvider)
}

func getOrganization(r *kit.Request) (*kit.Response, error) {
	org, ok := r.Store.Get("organization", r.Path["org"])
	if !ok {
		return nil, kit.NotFound()
	}
	if !r.Actor.Can("administration", "read") {
		for _, name := range ownerOnly {
			delete(org, name)
		}
	}
	return kit.JSON(http.StatusOK, r.Store.Public("organization", org)), nil
}

// listMembers answers a credential that may not read the members with the public ones, and then ignores role, as GitHub
// was seen to do for a login outside the organization.
func listMembers(r *kit.Request) (*kit.Response, error) {
	if _, ok := r.Store.Get("organization", r.Path["org"]); !ok {
		return nil, kit.NotFound()
	}
	role, filter := r.Query.Get("role"), r.Query.Get("filter")
	inside := r.Actor.Can("members", "read")
	members := []kit.Object{}
	for _, m := range r.Store.List("member", r.Path["org"]) {
		listed := m["public"] == true
		if inside {
			listed = role == "" || role == "all" || role == m["role"]
		}
		// Everybody here has a second factor, so the 2fa filters find nobody.
		if listed && (filter == "" || filter == "all") {
			members = append(members, r.Store.Public("member", m))
		}
	}
	return kit.Page(r, members)
}

func listTeams(r *kit.Request) (*kit.Response, error) {
	if _, ok := r.Store.Get("organization", r.Path["org"]); !ok {
		return nil, kit.NotFound()
	}
	if !r.Actor.Can("members", "read") {
		return nil, kit.Forbidden()
	}
	kind := r.Query.Get("team_type")
	teams := []kit.Object{}
	for _, t := range r.Store.List("team", r.Path["org"]) {
		if kind == "" || kind == "all" || kind == t["type"] {
			teams = append(teams, r.Store.Public("team", t))
		}
	}
	return kit.Page(r, teams)
}

func defaultConfigurations(r *kit.Request) (*kit.Response, error) {
	if _, ok := r.Store.Get("organization", r.Path["org"]); !ok {
		return nil, kit.NotFound()
	}
	if !r.Actor.Can("administration", "read") {
		return nil, kit.Forbidden()
	}
	out := []kit.Object{}
	for _, c := range r.Store.List("security_config", r.Path["org"]) {
		if c["default_for"] != "" {
			out = append(out, kit.Object{"default_for_new_repos": c["default_for"], "configuration": r.Store.Public("security_config", c)})
		}
	}
	return kit.JSON(http.StatusOK, out), nil
}

// listWebhooks answers a credential that may not read the webhooks with 404, the only refusal that GitHub documents.
func listWebhooks(r *kit.Request) (*kit.Response, error) {
	if _, ok := r.Store.Get("organization", r.Path["org"]); !ok || !r.Actor.Can("organization_hooks", "read") {
		return nil, kit.NotFound()
	}
	webhooks := []kit.Object{}
	for _, w := range r.Store.List("webhook", r.Path["org"]) {
		webhooks = append(webhooks, r.Store.Public("webhook", w))
	}
	return kit.JSON(http.StatusOK, webhooks), nil
}

func organization(r *kit.Request, _ kit.Object, args map[string]any) (any, error) {
	org, ok := r.Store.Get("organization", args["login"].(string))
	if !ok {
		return nil, kit.FieldError(fmt.Sprintf("Could not resolve to an Organization with the login of '%s'.", args["login"]), map[string]any{"type": "NOT_FOUND"})
	}
	return kit.Object{"id": org["node_id"], "databaseId": org["id"], "login": org["login"], "name": org["name"], "description": org["description"],
		"url": org["html_url"], "createdAt": org["created_at"], "updatedAt": org["updated_at"]}, nil
}

func forbidden() error {
	return kit.FieldError("Resource not accessible by personal access token", map[string]any{"type": "FORBIDDEN"})
}

func ipAllowListEntries(r *kit.Request, org kit.Object, args map[string]any) (any, error) {
	if args["first"] == nil && args["last"] == nil {
		return nil, kit.FieldError("You must provide a `first` or `last` value to properly paginate the `ipAllowListEntries` connection.", map[string]any{"type": "MISSING_PAGINATION_BOUNDARIES"})
	}
	for _, name := range []string{"first", "last"} {
		if n, _ := args[name].(int); n > 100 {
			return nil, kit.FieldError(fmt.Sprintf("Requesting %d records on the `ipAllowListEntries` connection exceeds the `%s` limit of 100 records.", n, name), map[string]any{"type": "EXCESSIVE_PAGINATION"})
		}
	}
	if !r.Actor.Can("administration", "read") {
		return nil, forbidden()
	}
	entries := r.Store.List("allowed", org["login"].(string))
	order, _ := args["orderBy"].(map[string]any)
	if by := map[string]string{"ALLOW_LIST_VALUE": "allowListValue", "CREATED_AT": "createdAt"}[fmt.Sprint(order["field"])]; by != "" {
		slices.SortStableFunc(entries, func(a, b kit.Object) int {
			out := cmp.Compare(fmt.Sprint(a[by]), fmt.Sprint(b[by]))
			if order["direction"] == "DESC" {
				return -out
			}
			return out
		})
	}
	return gql.Connection(entries, args)
}

func samlIdentityProvider(r *kit.Request, org kit.Object, _ map[string]any) (any, error) {
	if !r.Actor.Can("administration", "read") {
		return nil, forbidden()
	}
	if found := r.Store.List("identity_provider", org["login"].(string)); len(found) > 0 {
		return found[0], nil
	}
	return nil, nil
}
