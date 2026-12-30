# Compliance Framework Plugin For Github

This is the individual plugin for polling github settings for organizations and repositories to test for configuration flags that are going to fail compliance checks.

It authenticates to a GitHub organization with a personal access token or as a GitHub App installation (see [GitHub App authentication](#github-app-authentication)). In the future it should query security plans & repositories for specific settings

## Prerequisites

- GoReleaser https://goreleaser.com/install/
- One of these GitHub credentials for the organization to be queried:
  - a GitHub App with the read-only organization permissions *Administration* and *Members*
  - a Classic Personal Access Token with the `read:org` scope that belongs to an organization owner

  GitHub does not list fine-grained Personal Access Tokens among the credentials that can see the [SAML single sign-on data](#saml-single-sign-on-data).

  To a credential without access to the organization's members, GitHub lists the public members instead of the owners. The plugin detects this, sends an empty `members` list to policies and reports the run as failed, so `gh_org_owner_count` never counts the wrong people.

### Organization settings

GitHub shows some settings of an organization only to its owners, and leaves them out for others without an error. When one of `default_repository_permission`, `members_can_create_repositories`, `two_factor_requirement_enabled` or `web_commit_signoff_required` is missing, the plugin still sends its evidence, but reports the run as failed. The agent's own evidence, *CCF Agent is correctly capturing evidence*, then has the state `not-satisfied`, and the attached error names the missing settings.

### Teams data

The plugin sends the organization's teams to policies as `teams`. This needs the credentials listed under [Prerequisites](#prerequisites): read-only *Members* organization permission for a GitHub App, or a Classic Personal Access Token with the `read:org` scope that belongs to an organization owner. GitHub shows secret teams only to owners and to the members of the team, so another member's token gets a shorter list without an error.

An organization without teams gives an empty list. If a request fails, on any page of the list, the plugin leaves `teams` out and still sends its evidence, but reports the run as failed. Policies that depend on this data, such as `gh_org_team_based_access`, `gh_teams_privacy_closed` and `gh_teams_security_found`, should then report a skip reason instead of evaluating incomplete evidence, and the agent's own evidence shows the plugin's error. Policy releases up to v0.4.3 don't skip: `gh_org_team_based_access` and `gh_teams_security_found` report violations, and `gh_teams_privacy_closed` passes.

### SAML single sign-on data

The plugin reads the organization's SAML identity provider from GitHub's GraphQL API (`Organization.samlIdentityProvider`) and sends it to policies as `sso`. GitHub shows it only to:

- organization owners' Classic Personal Access Tokens with the `read:org` or `admin:org` scope
- GitHub App installation tokens with read or write access to *Members*

GitHub does not list fine-grained Personal Access Tokens among the credentials that can see it, so use one of the above if SSO policies are required.

- When GitHub returns no identity provider and no error, the plugin sends `sso.enabled: false`. GitHub gives the same answer when none is configured and when the token is not allowed to see it, so check the token before treating this as a finding.
- When the query fails, `sso` is `null`, and policies that depend on `sso` should report a skip reason. The plugin still sends its evidence, but reports the run as failed.
- GitHub exposes SAML enforcement only through the enterprise account ([`EnterpriseOwnerInfo.samlIdentityProviderSettingOrganizations`](https://docs.github.com/en/graphql/reference/enterprise-admin#object-enterpriseownerinfo)), which this plugin does not query, so it does not send an `enforced` value.
- An identity provider configured on the enterprise account, rather than on the organization, is not collected.

### Default code security configurations

The plugin sends the response of [`GET /orgs/{org}/code-security/configurations/defaults`](https://docs.github.com/en/rest/code-security/configurations?apiVersion=2022-11-28#get-default-code-security-configurations) to policies as `default_security_configs`. GitHub requires the caller to be an organization administrator or security manager, with one of:

- a Classic Personal Access Token with the `read:org` scope
- a fine-grained Personal Access Token or GitHub App installation token with read-only *Administration* organization permission

An organization without defaults gives an empty list. If the request fails, the plugin leaves `default_security_configs` out and still sends its evidence, but reports the run as failed. Policies that depend on this data, such as `gh_org_secret_scanning_enabled` and `gh_org_secret_dependabot_alerts`, then report a skip reason instead of evaluating incomplete evidence, and the agent's own evidence shows the plugin's error. Policy releases up to v0.4.3 report a violation instead.

### IP allow-list data

GitHub organization IP allow-list collection is disabled by default. Enable it only when the plugin is configured with a Classic Personal Access Token with organization administrator permissions. Classic PATs are broad credentials, so prefer leaving `collect_ip_allow_list` set to `false` unless IP allow-list policies are required.

Fine-grained Personal Access Tokens and GitHub App installation tokens may be able to read other organization settings, but GitHub does not currently allow them to query `organization.ipAllowListEntries` through GraphQL.

If IP allow-list data cannot be fetched, the plugin continues with partial data and policies that depend on `ip_allow_list` should report a skip reason instead of evaluating incomplete evidence.

### Webhook data

The plugin sends the organization's webhooks to policies as `webhooks` when `collect_webhooks` is `true`; the default is `false`. It sends the id, the scheme and host of the address, `active` and `insecure_ssl` of each. The credential needs the `admin:org_hook` scope for a Classic Personal Access Token that belongs to an organization owner, or read-only *Webhooks* organization permission for a GitHub App.

If the webhooks cannot be fetched, the plugin leaves `webhooks` out and reports the run as failed.

## Building

Once you are ready to serve the plugin, you need to build the binaries which can be used by the agent.

```shell
goreleaser release --snapshot --clean
```

## Usage

You can use this plugin by passing it to the compliance agent

```shell
agent --plugin=[PATH_TO_YOUR_BINARY]
```

## Plugin Configuration

The plugin configuration must be created and managed by the agent, but expects the following configuration keys to be set, otherwise it will fail.

Plugins read their configuration from environment variables, when the path matches the yaml structure.

In the example above, setting an empty token, and an environment variable `CCF_PLUGINS_GITHUB_CONFIG_TOKEN` will use the environment variable.

```shell
export CCF_PLUGINS_GITHUB_CONFIG_TOKEN="ghp_1234..."
export CCF_PLUGINS_GITHUB_CONFIG_COLLECT_IP_ALLOW_LIST="false"
export CCF_PLUGINS_GITHUB_CONFIG_COLLECT_WEBHOOKS="false"
```

```yaml
---
plugins:
  github:
    config:
      token: "" # Will be read from the CCF_PLUGINS_GITHUB_CONFIG_TOKEN environment variable
      organization: test-org # The name of the organization
      collect_ip_allow_list: false # Set to true only when using a Classic PAT and IP allow-list evidence is required
      collect_webhooks: false # Set to true only when the credential may read the webhooks and policies need them
      # base_url: https://github.example.com/api/v3/ # Only when the organization is not on github.com
```

`base_url` is the address of GitHub's REST API, `https://api.github.com/` by default. For GitHub Enterprise Server it is `https://HOSTNAME/api/v3/`, and the plugin then sends GraphQL queries to `https://HOSTNAME/api/graphql`. The plugin sends its credentials to this address, so use `https`. It has been tried against the emulator in [`emulator/`](emulator/README.md), and not against a GitHub Enterprise Server.

### GitHub App authentication

Instead of a token, the plugin can authenticate as a GitHub App installed on the organization.
Organizations can govern apps centrally, and the plugin only ever holds short-lived
installation tokens, which it renews as they expire.

1. Create a GitHub App (organization *Settings → Developer settings → GitHub Apps*) with
   read-only *Administration* and *Members* organization permissions, and generate a private
   key for it.
2. Install the app on the organization.
3. Configure the plugin with the app's ID, the installation's ID (the number at the end of the
   installation's settings URL) and the private key:

```yaml
---
plugins:
  github:
    config:
      app_id: "123456"
      installation_id: "78901234"
      # The PEM file the app's "Generate a private key" downloads (preferred), or
      private_key_file: /etc/ccf/github-app.pem
      # the key inline, as PEM or base64-encoded PEM, e.g. from
      # CCF_PLUGINS_GITHUB_CONFIG_PRIVATE_KEY
      # private_key: ""
      organization: test-org
```

A `token`, when set, takes precedence over the app settings. As noted above, GitHub does not
let app installation tokens read IP allow-list entries, so keep `collect_ip_allow_list` off.

## Releasing

This plugin is released using goreleaser to build binaries, and Docker to build OCI artifacts (WIP), which will ensure a binary is built for most OS and Architecture combinations.

You can find the binaries on each release of this plugin in the GitHub releases page.

You can find the OCI implementations in the GitHub Packages page.

[Not Yet Implemented] To run this plugin with the Compliance Agent, you can specify the release. The agent will take care of pulling the correct binary.

```shell
concom agent --plugin=https://github.com/compliance-framework/plugin-template/releases/tag/0.0.1
```
