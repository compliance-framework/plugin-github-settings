package internal

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	policy_manager "github.com/compliance-framework/agent/policy-manager"

	"github.com/compliance-framework/agent/runner/proto"
	"github.com/google/go-github/v93/github"
	"github.com/hashicorp/go-hclog"
)

type OrgSSO struct {
	Enabled   bool   `json:"enabled"`
	SSOURL    string `json:"sso_url"`
	IDPIssuer string `json:"idp_issuer"`
}

type IPAllowListEntry struct {
	AllowListValue string `json:"allow_list_value"`
	IsActive       bool   `json:"is_active"`
	Name           string `json:"name"`
}

// OrgWebhook is what policies need of an organization webhook. GitHub masks its secret, which is left out all the same,
// and URL has no user, path or query, because receivers put credentials there.
type OrgWebhook struct {
	ID          int64  `json:"id"`
	URL         string `json:"url"`
	Active      bool   `json:"active"`
	InsecureSSL string `json:"insecure_ssl"` // "0" verifies the certificate, "1" does not
}

// CollectOptions says which data to collect that needs more than the usual permissions.
type CollectOptions struct {
	IPAllowList bool
	Webhooks    bool
}

type GithubData struct {
	Settings    *github.Organization `json:"settings"`
	Members     []*github.User       `json:"members"`
	SSO         *OrgSSO              `json:"sso"`
	IPAllowList *[]IPAllowListEntry  `json:"ip_allow_list"`

	// Teams must never be sent as null: gh_org_team_based_access in policy releases up to v0.4.3 would silently
	// pass on null, while it treats a missing key like an empty list. omitzero leaves a nil slice (not collected)
	// out and keeps an empty one (no teams) as [].
	Teams []*github.Team `json:"teams,omitzero"`

	// DefaultSecurityConfigs is GitHub's response as is. It must never be sent as null: policy releases up to
	// v0.4.3 would silently pass on null. omitzero leaves a nil slice (not collected) out and keeps an empty one
	// (no defaults set) as [].
	DefaultSecurityConfigs []*github.CodeSecurityConfigurationWithDefaultForNewRepos `json:"default_security_configs,omitzero"`

	// Webhooks is left out when it was not collected, so that policies don't take that for an organization without any.
	Webhooks []OrgWebhook `json:"webhooks,omitzero"`
}

type DataFetcher struct {
	logger hclog.Logger
	client *github.Client
}

func NewDataFetcher(logger hclog.Logger, client *github.Client) *DataFetcher {
	return &DataFetcher{
		logger: logger,
		client: client,
	}
}

func (df DataFetcher) FetchData(ctx context.Context, organization string, collect CollectOptions) (*GithubData, []*proto.Step, error) {
	steps := make([]*proto.Step, 0)

	steps = append(steps, &proto.Step{
		Title:       "Configure the Github Client with the Personal Access Token",
		Description: "Using the helper functions within the client, creates a Github API client that can query the API",
	})

	steps = append(steps, &proto.Step{
		Title:       "Query the organization endpoint",
		Description: "Using the client's native APIs, Get all the information from the organization endpoint",
		Remarks:     policy_manager.Pointer("More information about data being sent back can be found here: https://docs.github.com/en/rest/orgs/orgs?apiVersion=2022-11-28#get-an-organization"),
	})

	steps = append(steps, &proto.Step{
		Title:       "Get Teams",
		Description: "Using the client's native APIs, Get all the information from the teams endpoint",
		Remarks:     policy_manager.Pointer("More information about data being sent back can be found here: https://docs.github.com/en/rest/teams/teams?apiVersion=2022-11-28#list-teams"),
	})

	steps = append(steps, &proto.Step{
		Title:       "Get Admin Members",
		Description: "Using the client's native APIs, list organization members with the owner/admin role",
		Remarks:     policy_manager.Pointer("More information about data being sent back can be found here: https://docs.github.com/en/rest/orgs/members?apiVersion=2022-11-28#list-organization-members"),
	})

	steps = append(steps, &proto.Step{
		Title:       "Get SSO Configuration",
		Description: "Fetches the organization's SAML identity provider via the GitHub GraphQL API. GitHub exposes SAML enforcement only through the enterprise account, which this plugin does not query",
		Remarks:     policy_manager.Pointer("More information: https://docs.github.com/en/graphql/reference/orgs#object-organizationidentityprovider"),
	})

	steps = append(steps, &proto.Step{
		Title:       "Get Default Code Security Configurations",
		Description: "Using the client's native APIs, get the code security configurations applied by default to new repositories in the organization",
		Remarks:     policy_manager.Pointer("More information about data being sent back can be found here: https://docs.github.com/en/rest/code-security/configurations?apiVersion=2022-11-28#get-default-code-security-configurations"),
	})

	if collect.IPAllowList {
		steps = append(steps, &proto.Step{
			Title:       "Get IP Allow-List",
			Description: "Fetches the IP allow-list entries for the organization via the GitHub GraphQL API",
			Remarks:     policy_manager.Pointer("More information: https://docs.github.com/en/graphql/reference/objects#ipallowlistentry"),
		})
	}

	if collect.Webhooks {
		steps = append(steps, &proto.Step{
			Title:       "Get Webhooks",
			Description: "Using the client's native APIs, list the organization's webhooks",
			Remarks:     policy_manager.Pointer("More information about data being sent back can be found here: https://docs.github.com/en/rest/orgs/webhooks?apiVersion=2022-11-28#list-organization-webhooks"),
		})
	}

	org, _, err := df.client.Organizations.Get(ctx, organization)
	if err != nil {
		df.logger.Error("Error getting organization information", "org", organization, "error", err)
		return nil, nil, err
	}

	accumulatedErrors := missingSettings(org)
	if accumulatedErrors != nil {
		df.logger.Warn("GitHub left settings out of the organization", "org", organization, "error", accumulatedErrors)
	}
	allTeams := make([]*github.Team, 0)
	paginationOpt := &github.ListOptions{PerPage: 100}

	for {
		teams, resp, err := df.client.Teams.ListTeams(ctx, organization, paginationOpt)
		if err != nil {
			df.logger.Warn("Skipping teams collection after GitHub API error", "org", organization, "error", err)
			accumulatedErrors = errors.Join(accumulatedErrors, fmt.Errorf("failed to fetch teams: %w", err))
			allTeams = nil // an incomplete list would look like the whole organization to policies
			break
		}

		allTeams = append(allTeams, teams...)
		if resp.NextPage == 0 {
			break
		}
		paginationOpt.Page = resp.NextPage
	}

	allAdminMembers := make([]*github.User, 0)
	memberOpt := &github.ListMembersOptions{
		Role:        "admin",
		ListOptions: github.ListOptions{PerPage: 100},
	}

	for {
		members, resp, err := df.client.Organizations.ListMembers(ctx, organization, memberOpt)
		if err != nil {
			df.logger.Warn("Skipping admin member collection after GitHub API error", "org", organization, "error", err)
			accumulatedErrors = errors.Join(accumulatedErrors, fmt.Errorf("failed to fetch admin members: %w", err))
			break
		}

		allAdminMembers = append(allAdminMembers, members...)
		if resp.NextPage == 0 {
			if err := df.verifyOwners(ctx, organization, allAdminMembers); err != nil {
				df.logger.Warn("Discarding admin members that could not be verified as owners", "org", organization, "error", err)
				accumulatedErrors = errors.Join(accumulatedErrors, fmt.Errorf("failed to verify admin members: %w", err))
				allAdminMembers = make([]*github.User, 0)
			}
			break
		}
		memberOpt.Page = resp.NextPage
	}

	ssoData, err := df.fetchSSO(ctx, organization)
	if err != nil {
		df.logger.Warn("Skipping SSO collection after GitHub API error", "org", organization, "error", err)
		accumulatedErrors = errors.Join(accumulatedErrors, fmt.Errorf("failed to fetch SSO configuration: %w", err))
		ssoData = nil
	}

	defaultSecurityConfigs, err := df.fetchDefaultSecurityConfigs(ctx, organization)
	if err != nil {
		df.logger.Warn("Skipping default code security configurations collection after GitHub API error", "org", organization, "error", err)
		accumulatedErrors = errors.Join(accumulatedErrors, fmt.Errorf("failed to fetch default code security configurations: %w", err))
	}

	var ipAllowList []IPAllowListEntry
	if collect.IPAllowList {
		ipAllowList, err = df.fetchIPAllowList(ctx, organization)
		if err != nil {
			df.logger.Warn("Skipping IP allow-list collection after GitHub API error", "org", organization, "error", err)
			accumulatedErrors = errors.Join(accumulatedErrors, fmt.Errorf("failed to fetch IP allow-list. Please confirm a Classic token PAT is used to gather IP allowlist information: %w", err))
			ipAllowList = nil
		}
	}

	var webhooks []OrgWebhook
	if collect.Webhooks {
		webhooks, err = df.fetchWebhooks(ctx, organization)
		if err != nil {
			df.logger.Warn("Skipping webhook collection after GitHub API error", "org", organization, "error", err)
			accumulatedErrors = errors.Join(accumulatedErrors, fmt.Errorf("failed to fetch webhooks: %w", err))
		}
	}

	return &GithubData{
		Settings:    org,
		Teams:       allTeams,
		Members:     allAdminMembers,
		SSO:         ssoData,
		IPAllowList: &ipAllowList,

		DefaultSecurityConfigs: defaultSecurityConfigs,
		Webhooks:               webhooks,
	}, steps, accumulatedErrors
}

// missingSettings returns an error that names the settings that policies read and that GitHub left out. To a credential
// that is not an organization owner's, GitHub answers 200 without them. Policies skip on a missing setting, so without
// this error nothing would tell that it was not evaluated.
func missingSettings(org *github.Organization) error {
	var missing []string
	for _, setting := range []struct {
		name string
		sent bool
	}{
		{"default_repository_permission", org.DefaultRepoPermission != nil},
		{"members_can_create_repositories", org.MembersCanCreateRepos != nil},
		{"two_factor_requirement_enabled", org.TwoFactorRequirementEnabled != nil},
		{"web_commit_signoff_required", org.WebCommitSignoffRequired != nil},
	} {
		if !setting.sent {
			missing = append(missing, setting.name)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("failed to read organization settings: GitHub left out %s, which it shows only to an organization owner. "+
		"Use a GitHub App installed on the organization with the read-only Administration and Members organization permissions, "+
		"or a Classic Personal Access Token with the read:org scope that belongs to an organization owner", strings.Join(missing, ", "))
}

// verifyOwners returns an error unless admins, the complete role=admin member list, holds only owners. To a
// credential without access to the organization's members, GitHub answers 200 with the public members and ignores
// the role filter. Nobody has both roles, so anyone who is also listed with role=member gives that away. One page is
// enough: when the filter is ignored, both lists are the same.
func (df DataFetcher) verifyOwners(ctx context.Context, organization string, admins []*github.User) error {
	if len(admins) == 0 {
		return nil
	}

	members, _, err := df.client.Organizations.ListMembers(ctx, organization, &github.ListMembersOptions{
		Role:        "member",
		ListOptions: github.ListOptions{PerPage: 100},
	})
	if err != nil {
		return fmt.Errorf("listing ordinary members to compare with: %w", err)
	}

	adminIDs := make(map[int64]struct{}, len(admins))
	for _, admin := range admins {
		adminIDs[admin.GetID()] = struct{}{}
	}
	for _, member := range members {
		if _, ok := adminIDs[member.GetID()]; ok {
			return fmt.Errorf("GitHub ignored the owner filter and listed the same people as owners and as ordinary members of %q, "+
				"because the credential has no access to the organization's members. Use a GitHub App installed on the organization "+
				"with the read-only Administration and Members organization permissions, or a Classic Personal Access Token with the "+
				"read:org scope that belongs to an organization owner", organization)
		}
	}
	return nil
}

// fetchDefaultSecurityConfigs returns a non-nil slice on success and nil on failure.
func (df DataFetcher) fetchDefaultSecurityConfigs(ctx context.Context, organization string) ([]*github.CodeSecurityConfigurationWithDefaultForNewRepos, error) {
	configs, _, err := df.client.Organizations.ListDefaultCodeSecurityConfigurations(ctx, organization)
	if err != nil {
		return nil, err
	}
	if configs == nil {
		configs = make([]*github.CodeSecurityConfigurationWithDefaultForNewRepos, 0)
	}
	return configs, nil
}

// fetchWebhooks returns a non-nil slice on success and nil on failure: an incomplete list would look like all of them.
func (df DataFetcher) fetchWebhooks(ctx context.Context, organization string) ([]OrgWebhook, error) {
	webhooks := make([]OrgWebhook, 0)
	opt := &github.ListOptions{PerPage: 100}
	for {
		req, err := df.client.NewRequest(ctx, http.MethodGet, fmt.Sprintf("orgs/%s/webhooks?per_page=%d&page=%d", organization, opt.PerPage, max(opt.Page, 1)), nil)
		if err != nil {
			return nil, err
		}
		var page []*github.Hook
		resp, err := df.client.Do(req, &page)
		if err != nil {
			return nil, err
		}
		for _, hook := range page {
			config := hook.GetConfig()
			address, err := url.Parse(config.GetURL())
			if err != nil {
				return nil, fmt.Errorf("webhook %d has an address that cannot be parsed", hook.GetID()) // the error would repeat the address
			}
			webhooks = append(webhooks, OrgWebhook{
				ID:          hook.GetID(),
				URL:         address.Scheme + "://" + address.Host,
				Active:      hook.GetActive(),
				InsecureSSL: config.GetInsecureSSL(),
			})
		}
		if resp.NextPage == 0 {
			return webhooks, nil
		}
		opt.Page = resp.NextPage
	}
}

func (df DataFetcher) fetchSSO(ctx context.Context, organization string) (*OrgSSO, error) {
	var data struct {
		Organization *struct {
			SAMLIdentityProvider *struct {
				SSOURL string `json:"ssoUrl"`
				Issuer string `json:"issuer"`
			} `json:"samlIdentityProvider"`
		} `json:"organization"`
	}

	query := `query($login: String!) {
		organization(login: $login) {
			samlIdentityProvider {
				ssoUrl
				issuer
			}
		}
	}`

	if err := df.queryGraphQL(ctx, query, map[string]interface{}{"login": organization}, &data); err != nil {
		return nil, fmt.Errorf("querying SAML identity provider: %w", err)
	}
	if data.Organization == nil {
		return nil, fmt.Errorf("GraphQL response has no organization %q", organization)
	}

	// GitHub answers null without an error both when no identity provider is configured and when the token may
	// not see it, so "disabled" can also mean "not visible". The README lists the tokens that can see it.
	provider := data.Organization.SAMLIdentityProvider
	if provider == nil {
		return &OrgSSO{Enabled: false}, nil
	}

	// GitHub exposes SAML enforcement only through the enterprise account
	// (EnterpriseOwnerInfo.samlIdentityProviderSettingOrganizations), which this plugin does not query.
	return &OrgSSO{
		Enabled:   true,
		SSOURL:    provider.SSOURL,
		IDPIssuer: provider.Issuer,
	}, nil
}

// graphQLPath returns the path of the GraphQL API that belongs to a REST address: /graphql beside api.github.com's
// REST API, and /api/graphql on GitHub Enterprise Server, whose REST API is at /api/v3/.
func graphQLPath(restURL string) (string, error) {
	u, err := url.Parse(restURL)
	if err != nil {
		return "", fmt.Errorf("parsing the address of the REST API: %w", err)
	}
	path := u.Path
	if strings.HasSuffix(path, "/api/v3/") {
		path = strings.TrimSuffix(path, "v3/")
	}
	return path + "graphql", nil
}

// queryGraphQL runs a query against the GitHub GraphQL API and decodes the response's data into data, a pointer.
// GraphQL reports failures with HTTP 200, so data may only be used when the returned error is nil.
func (df DataFetcher) queryGraphQL(ctx context.Context, query string, variables map[string]interface{}, data interface{}) error {
	body := struct {
		Query     string                 `json:"query"`
		Variables map[string]interface{} `json:"variables"`
	}{Query: query, Variables: variables}

	path, err := graphQLPath(df.client.BaseURL())
	if err != nil {
		return err
	}
	req, err := df.client.NewRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return fmt.Errorf("building GraphQL request: %w", err)
	}

	response := struct {
		Data   interface{} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}{Data: data}
	if _, err := df.client.Do(req, &response); err != nil {
		return fmt.Errorf("executing GraphQL query: %w", err)
	}
	if len(response.Errors) > 0 {
		return fmt.Errorf("GraphQL error: %s", response.Errors[0].Message)
	}
	return nil
}

func (df DataFetcher) fetchIPAllowList(ctx context.Context, organization string) ([]IPAllowListEntry, error) {
	type ipAllowListEntryNode struct {
		AllowListValue string `json:"allowListValue"`
		IsActive       bool   `json:"isActive"`
		Name           string `json:"name"`
	}
	type ipAllowListEdge struct {
		Node ipAllowListEntryNode `json:"node"`
	}
	type ipAllowListConnection struct {
		Edges    []ipAllowListEdge `json:"edges"`
		PageInfo struct {
			HasNextPage bool    `json:"hasNextPage"`
			EndCursor   *string `json:"endCursor"`
		} `json:"pageInfo"`
	}
	type orgNode struct {
		IPAllowListEntries ipAllowListConnection `json:"ipAllowListEntries"`
	}
	type graphqlData struct {
		Organization orgNode `json:"organization"`
	}

	query := `query($login: String!, $after: String) {
		organization(login: $login) {
			ipAllowListEntries(first: 100, after: $after) {
				edges {
					node {
						allowListValue
						isActive
						name
					}
				}
				pageInfo {
					hasNextPage
					endCursor
				}
			}
		}
	}`

	entries := make([]IPAllowListEntry, 0)
	var after *string
	for {
		var data graphqlData
		variables := map[string]interface{}{
			"login": organization,
			"after": after,
		}
		if err := df.queryGraphQL(ctx, query, variables, &data); err != nil {
			return nil, fmt.Errorf("querying IP allow-list entries: %w", err)
		}

		connection := data.Organization.IPAllowListEntries
		for _, edge := range connection.Edges {
			entries = append(entries, IPAllowListEntry{
				AllowListValue: edge.Node.AllowListValue,
				IsActive:       edge.Node.IsActive,
				Name:           edge.Node.Name,
			})
		}

		if !connection.PageInfo.HasNextPage {
			break
		}
		if connection.PageInfo.EndCursor == nil {
			return nil, fmt.Errorf("GraphQL response indicated another IP allow-list page without an end cursor")
		}
		after = connection.PageInfo.EndCursor
	}
	return entries, nil
}
