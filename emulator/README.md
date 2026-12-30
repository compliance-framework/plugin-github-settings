# GitHub API emulator

A small server that answers the GitHub API operations this plugin reads, from made-up organizations. It is meant for
testing the plugin without a GitHub organization or a real credential.

It is written with the kit of the CCF plugin harness
([ccf-plugin-harness](https://github.com/compliance-framework/ccf-plugin-harness)), at the version in `go.mod`. It is a
Go module of its own, so the plugin's build and tests do not include it.

## Running and checking it

At the root of the repo:

```shell
make emulator-run          # start it on a port of this machine
make emulator-conformance  # check its answers against GitHub's specifications, with go-github
```

`go -C emulator tool harness dev --dir .` starts it with the harness's proxy in front, which judges what a client asks.

The CI job `emulator` runs the module's tests and the conformance suite, and checks that every scenario applies. It then runs
the plugin against the emulator.

## Layout

| Path | What it is |
|---|---|
| `handlers/` | The code that answers each operation |
| `harness.yaml` | What GitHub's specifications leave out: addresses, the form of errors, rate limits, and which objects the emulator stores |
| `scenarios/` | The data and faults that the emulator can start with. The others extend `baseline.yaml` |
| `conformance/` | Checks of the answers, made with go-github, the client library that the plugin uses |
| `emulator.go`, `cmd/` | The package that ties the parts together, and its main package |
| `emulator_test.go` | Checks that the emulator itself calls nobody |
| `go.mod`, `go.sum` | The module, and the version of the harness |
| `Dockerfile`, `.dockerignore` | An image of the emulator. Nothing publishes it yet |
| `scope.json` | **Generated, do not edit.** The operations, credentials and faults to cover |
| `spec/` | **Generated, do not edit.** The parts of GitHub's REST and GraphQL specifications that the scope needs, with their licences (MIT and CC-BY-4.0) and `NOTICE` |
| `spec.lock` | **Generated, do not edit.** Where the specifications come from, and their checksums |

Outside this folder:

| Path | What it is |
|---|---|
| `integration/` | Tests that run the plugin against the emulator, a module of their own: `make integration-test` |
| `e2e/plugin.yaml` | The plugin's configuration for the harness, once with a token and once as a GitHub App |
| `e2e/scenarios/<check>/` | For each check of the policies in [plugin-github-settings-policies](https://github.com/compliance-framework/plugin-github-settings-policies), `pass.yaml`, on which it passes, and `fail.yaml`, on which it fails. They extend `scenarios/baseline.yaml` here |
| `e2e/checks.json` | The checks of those policies, and the ids of their violations |
| `e2e/check.sh` | Runs the plugin with the harness, as CI does. `e2e/check.sh collect OUT` says whether the plugin reads all that the scope has. `e2e/check.sh policies OUT POLICIES BIN` says whether each policy finds what its scenarios expect |

A new or changed policy needs its two scenarios, and its line in `e2e/checks.json`, added or changed here. `harness e2e run`
looks for the scenarios as `scenarios/<check>/` in the policies' repo, so copy them into a checkout of that repo for that run.

For `e2e/check.sh policies`, `harness` and `harness-policy` come from the archive of the
[harness release](https://github.com/compliance-framework/ccf-plugin-harness/releases) that `go.mod` names, and the agent
from `go install github.com/compliance-framework/agent@VERSION`, with the version in the plugin's `go.mod`.

## Operations

| Operation | What it answers |
|---|---|
| `orgs/get` | The organization and its settings |
| `orgs/list-members` | The members, by role, in pages |
| `teams/list` | The teams, in pages |
| `code-security/get-default-configurations` | The code security configurations that new repositories get |
| `orgs/list-webhooks` | The webhooks, in pages |
| GraphQL `Organization.samlIdentityProvider` | The SAML identity provider, or null |
| GraphQL `Organization.ipAllowListEntries` | The IP allow list, in pages |

The scope also lists `apps/create-installation-access-token`. The harness answers that one, so that the plugin can sign
in as a GitHub App.

## Scenarios

| Scenario | What it plays |
|---|---|
| `baseline` | An organization that every policy should pass |
| `edges` | Compliant by the other ways: no default permission, five owners, two configurations, one active address, a team with "security" in its description only |
| `worst` | Every setting is wrong |
| `nothing` | Admin by default, no owner, no address, no configuration, public repositories only, one secret team, no security team |
| `many` | More of everything than one page has, and what matters is on the last one |
| `config-not-set` | The default configuration says nothing |
| `private-config-off` | The configuration for private repositories has everything off |
| `public-config-only` | Gists only, and a default configuration for public repositories only |
| `privacy-missing` | A team without its visibility, which the specification allows |
| `no-members` | The credential may not read teams, and sees only the public members |
| `not-an-owner` | The credential belongs to nobody who owns the organization |
| `outsider` | The credential belongs to nobody in the organization, which has six owners and shows one ordinary member |
| `token-revoked` | The token is refused at the first call, `orgs/get` |
| `org-fails` | The organization cannot be read |
| `members-fail` | The members cannot be read |
| `teams-page-2-fails` | The second page of the teams fails, where the secret team is |
| `webhooks-page-2-fails` | The second page of the webhooks fails, where the insecure one is |
| `sso-fails` | The first GraphQL call fails, which is the one for SSO |
| `graphql-error` | GraphQL answers with errors and the status 200 |
| `rate-limited` | The rate limit is reached at the teams |
| `secondary-limit` | A secondary rate limit is reached at the teams |
| `disconnect` | The connection ends at the teams |
| `slow` | GitHub takes three seconds to answer `orgs/get` |

## Known differences from GitHub

- **A SAML provider that the credential may not see.** The emulator answers a `FORBIDDEN` error. GitHub was seen to
  answer null without an error for a token of somebody who does not own the organization.
- **Who may see the SAML provider.** The emulator asks for the *administration* permission. GitHub documents
  organization owners, their classic tokens with `read:org` or `admin:org`, and Apps with access to *members*.
- **Who may read the IP allow list.** The emulator again asks only for the *administration* permission, whatever the
  kind of credential. The plugin's README says that GitHub refuses fine-grained tokens and App installation tokens.
- **Members without access.** Without the *members* permission the emulator answers `orgs/list-members` with the public
  members and ignores `role`. GitHub documents that public members need no permission, and was seen to ignore
  `role=admin` for a login outside the organization. For an App or a fine-grained token without the permission
  this is an assumption.
- **Webhooks without access.** The emulator answers 404 without the *organization_hooks* permission, the only refusal that
  GitHub's specification lists. Which status GitHub sends is an assumption.
- **Secret teams.** The emulator lists every team to a credential that may read members. GitHub lists only the teams that
  are visible to the caller, so a token that is not an owner's can miss secret ones.
- **What `orgs/get` leaves out.** GitHub documents that only an owner sees the full details, but not which fields
  others miss. The list in `handlers/handlers.go` (`ownerOnly`) is an assumption.
- **A rate limit on GraphQL.** The emulator answers with the status 403, as for REST. GitHub documents 200 with an error
  for the primary limit, and 200 or 403 for a secondary one. No scenario here plays this.
