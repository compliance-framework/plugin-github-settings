// Package conformance drives the emulator with go-github, as the plugin does.
package conformance

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/bradleyfalzon/ghinstallation/v2"
	"github.com/google/go-github/v93/github"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"

	emulator "github.com/compliance-framework/plugin-github-settings/emulator"
)

type client = *github.Client

func newClient(e conformance.Endpoint) (client, error) {
	transport := http.RoundTripper(&bearer{e.Auth.Token, e.Transport})
	if e.Auth.Kind == "github-app" {
		app, err := ghinstallation.New(e.Transport, e.Auth.App.ID, e.Auth.App.InstallationID, e.Auth.App.Key)
		if err != nil {
			return nil, err
		}
		app.BaseURL = strings.TrimSuffix(e.URL, "/")
		transport = app
	}
	return github.NewClient(github.WithHTTPClient(&http.Client{Transport: transport}), github.WithURLs(&e.URL, &e.URL))
}

type bearer struct {
	token string
	next  http.RoundTripper
}

func (b *bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

// document is the plugin's query, with the size of a page and the identity provider beside it.
const document = `query($login: String!, $first: Int, $after: String) {
	organization(login: $login) {
		samlIdentityProvider { id issuer ssoUrl }
		ipAllowListEntries(first: $first, after: $after) {
			edges { node { id allowListValue isActive name } }
			pageInfo { hasNextPage endCursor }
		}
	}
}`

var bindings = map[string]conformance.Call[client]{
	"orgs/get": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Organizations.Get(ctx, in.Path("org"))
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"orgs/list-members": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Organizations.ListMembers(ctx, in.Path("org"), &github.ListMembersOptions{
			Role: in.Query("role"), Filter: in.Query("filter"), ListOptions: github.ListOptions{Page: in.Int("page"), PerPage: in.Int("per_page")},
		})
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"teams/list": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Teams.ListTeams(ctx, in.Path("org"), &github.ListOptions{Page: in.Int("page"), PerPage: in.Int("per_page")})
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"code-security/get-default-configurations": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Organizations.ListDefaultCodeSecurityConfigurations(ctx, in.Path("org"))
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"orgs/list-webhooks": func(ctx context.Context, c client, in conformance.Input) (conformance.Output, error) {
		o, r, err := c.Organizations.ListHooks(ctx, in.Path("org"), &github.ListOptions{Page: in.Int("page"), PerPage: in.Int("per_page")})
		return conformance.Out(o, conformance.NextPage(r)), err
	},
	"Query.organization": conformance.Query[client](document),
}

func TestConformance(t *testing.T) {
	conformance.Run(t, conformance.Suite[client]{Contract: emulator.Contract, Register: emulator.Register, NewClient: newClient, Bindings: bindings})
}
