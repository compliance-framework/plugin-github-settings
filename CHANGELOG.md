# Changelog

## [0.10.0](https://github.com/compliance-framework/plugin-github-settings/compare/v0.9.0...v0.10.0) (2026-12-31)


### ⚠ BREAKING CHANGES

* **deps:** `SponsorshipChanges.Tier` is now a `*SponsorshipTierChange` and `SponsorshipChanges.PrivacyLevel` is now a `*SponsorshipPrivacyLevelChange`. `SponsorshipTier` now holds the fields of a tier instead of `From`.
    - refactor!: Rename `RepositoriesService.Edit` to `Update` and introduce
    `UpdateRepositoryRequest`
    ([#&#8203;4829](https://redirect.github.com/google/go-github/issues/4829))
    `RepositoriesService.Edit` is renamed to `Update` and
    takes an `UpdateRepositoryRequest` by value instead of a `*Repository`.
    - chore!: Remove the closed down Packages and shared storage billing
    endpoints
    ([#&#8203;4823](https://redirect.github.com/google/go-github/issues/4823))
    `BillingService.GetOrganizationPackagesBilling`,
    `BillingService.GetOrganizationStorageBilling`,
    `BillingService.GetPackagesBilling`, `BillingService.GetStorageBilling`,
    `PackagesBilling` and `StorageBilling` are removed.
    - fix!: Correct DeploymentReviewEvent requestor tag
    ([#&#8203;4827](https://redirect.github.com/google/go-github/issues/4827))
    `DeploymentReviewEvent.Requester` is renamed to
    `DeploymentReviewEvent.Requestor`, and its accessor `GetRequester` to
    `GetRequestor`.
    - refactor!: Pass `PullRequestReviewRequest` by value and match it to
    the OpenAPI schema
    ([#&#8203;4815](https://redirect.github.com/google/go-github/issues/4815))
    `PullRequestsService.CreateReview` now takes
    `PullRequestReviewRequest` by value, `PullRequestReviewRequest.NodeID`
    is removed, and `DraftReviewComment.Path` and `DraftReviewComment.Body`
    are now `string`.
    - fix!: Return a slice from GetOrganizationCustomPropertySchema
    ([#&#8203;4822](https://redirect.github.com/google/go-github/issues/4822))
    `EnterpriseService.GetOrganizationCustomPropertySchema`
    now returns `[]*CustomProperty` instead of
    `*EnterpriseCustomPropertySchema`.
    - fix!: Use cursor pagination for custom patterns
    ([#&#8203;4816](https://redirect.github.com/google/go-github/issues/4816))
    `SecretScanningCustomPatternListOptions` no longer
    embeds `ListOptions`; use the new `After` and `Before` cursor fields
    instead of `Page` and `PerPage`.
    - fix!: Correct CustomPatternBackfillScan pattern_name JSON tag
    ([#&#8203;4818](https://redirect.github.com/google/go-github/issues/4818))
    `CustomPatternBackfillScan.PatternSlug` is renamed to
    `CustomPatternBackfillScan.PatternName`, and its accessor
    `GetPatternSlug` to `GetPatternName`.
    - fix!: Decode PackageVersion rubygems_metadata from package webhooks
    ([#&#8203;4819](https://redirect.github.com/google/go-github/issues/4819))
    `PackageVersion.RubyMetadata` (`map[string]any`, tagged
    `ruby_metadata`) is replaced by `PackageVersion.RubygemsMetadata`
    (`[]*PackageRubygemsMetadata`, tagged `rubygems_metadata`), and its
    accessor `GetRubyMetadata` by `GetRubygemsMetadata`.
    - fix!: Correct RepositoryCodeSecurityConfiguration status JSON tag
    ([#&#8203;4820](https://redirect.github.com/google/go-github/issues/4820))
    `RepositoryCodeSecurityConfiguration.State` is renamed
    to `RepositoryCodeSecurityConfiguration.Status`, and its accessor
    `GetState` to `GetStatus`.
    - feat!: Add user Copilot Space and resources endpoints
    ([#&#8203;4805](https://redirect.github.com/google/go-github/issues/4805))
    `CreateOrganizationCopilotSpaceRequest` and
    `UpdateOrganizationCopilotSpaceRequest` are renamed to
    `CreateCopilotSpaceRequest` and `UpdateCopilotSpaceRequest`.
    - fix!: Correct EnterpriseTeam members_url JSON tag
    ([#&#8203;4812](https://redirect.github.com/google/go-github/issues/4812))
    `EnterpriseTeam.MemberURL` is renamed to
    `EnterpriseTeam.MembersURL`, and its accessor `GetMemberURL` to
    `GetMembersURL`.
    - refactor!: Rename `PagesUpdate` and `PagesUpdateWithoutCNAME` to
    `UpdatePagesRequest` and `UpdatePagesGHESRequest` and pass them by value
    ([#&#8203;4809](https://redirect.github.com/google/go-github/issues/4809))
    `PagesUpdate` and `PagesUpdateWithoutCNAME` are renamed
    to `UpdatePagesRequest` and `UpdatePagesGHESRequest`, and
    `RepositoriesService.UpdatePages` and `UpdatePagesGHES` now take them by
    value.
    - refactor!: Rename `ProtectionRequest` to
    `UpdateBranchProtectionRequest` and pass it by value
    ([#&#8203;4803](https://redirect.github.com/google/go-github/issues/4803))
    `ProtectionRequest` is renamed to
    `UpdateBranchProtectionRequest` and
    `RepositoriesService.UpdateBranchProtection` now takes it by value; its
    `RequireLinearHistory` field is renamed to `RequiredLinearHistory` and
    its `RequiredStatusChecks` field is now the new
    `ProtectionRequiredStatusChecksRequest`, and the `Contexts` and `Checks`
    fields of `RequiredStatusChecks` are now plain slices.
    - refactor!: Rename `RequiredStatusChecksRequest` to
    `UpdateRequiredStatusChecksRequest` and pass it by value
    ([#&#8203;4801](https://redirect.github.com/google/go-github/issues/4801))
    `RequiredStatusChecksRequest` is renamed to
    `UpdateRequiredStatusChecksRequest` and
    `RepositoriesService.UpdateRequiredStatusChecks` now takes it by value.
    - refactor!: Rename `PullRequestReviewsEnforcementUpdate` to
    `UpdatePullRequestReviewEnforcementRequest` and pass it by value
    ([#&#8203;4798](https://redirect.github.com/google/go-github/issues/4798))
    `PullRequestReviewsEnforcementUpdate` is renamed to
    `UpdatePullRequestReviewEnforcementRequest` and
    `RepositoriesService.UpdatePullRequestReviewEnforcement` now takes it by
    value; its `BypassPullRequestAllowancesRequest` and
    `DismissalRestrictionsRequest` fields are renamed to
    `BypassPullRequestAllowances` and `DismissalRestrictions`, and its
    `RequiredApprovingReviewCount` field is now `*int`.
    - fix!: Use User for Discussion.AnswerChosenBy
    ([#&#8203;4770](https://redirect.github.com/google/go-github/issues/4770))
    `Discussion.AnswerChosenBy` is now `*User` instead of
    `*string`, and `GetAnswerChosenBy` returns `*User`.
    - fix!: Use cursor pagination for ListAttestations
    ([#&#8203;4755](https://redirect.github.com/google/go-github/issues/4755))
    `ListAttestations` and `ListAttestationsIter` on
    `OrganizationsService`, `RepositoriesService` and `UsersService` now
    take `*ListCursorOptions` instead of `*ListOptions`; callers passing
    `&ListOptions{PerPage: n}` should pass `&ListCursorOptions{PerPage: n}`
    (`nil` still works).
    - feat!: Add `Status` filter to `ListHookDeliveries`
    ([#&#8203;4730](https://redirect.github.com/google/go-github/issues/4730))
    `AppsService.ListHookDeliveries`,
    `OrganizationsService.ListHookDeliveries` and
    `RepositoriesService.ListHookDeliveries` (and their `Iter` variants) now
    take `*ListHookDeliveriesOptions` instead of `*ListCursorOptions`.
    - fix!: Correct Invitation invitation_teams_url JSON tag
    ([#&#8203;4738](https://redirect.github.com/google/go-github/issues/4738))
    `Invitation.InvitationTeamURL` is renamed to
    `Invitation.InvitationTeamsURL`, and its accessor `GetInvitationTeamURL`
    to `GetInvitationTeamsURL`.
    - refactor!: Rename `CustomDeploymentProtectionRuleRequest` to
    `CreateCustomDeploymentProtectionRuleRequest` and pass it by value
    ([#&#8203;4712](https://redirect.github.com/google/go-github/issues/4712))
    `CustomDeploymentProtectionRuleRequest` is renamed to
    `CreateCustomDeploymentProtectionRuleRequest`;
    `RepositoriesService.CreateCustomDeploymentProtectionRule` now takes it
    by value.
    - refactor!: Rename `MaintenanceOptions` to
    `SetMaintenanceStatusRequest` and `CreateMaintenance` to
    `SetMaintenanceStatus`, and pass it by value
    ([#&#8203;4708](https://redirect.github.com/google/go-github/issues/4708))
    `MaintenanceOptions` is renamed to
    `SetMaintenanceStatusRequest`; `EnterpriseService.CreateMaintenance` is
    renamed to `SetMaintenanceStatus`, drops its `enable` parameter in favor
    of `SetMaintenanceStatusRequest.Enabled`, and takes the request by
    value.
    - fix!: Remove fields that can no longer be updated from
    `EnterpriseUpdateBudget`
    ([#&#8203;4699](https://redirect.github.com/google/go-github/issues/4699))
    `EnterpriseUpdateBudget.BudgetScope`,
    `EnterpriseUpdateBudget.BudgetEntityName`,
    `EnterpriseUpdateBudget.BudgetType`, and
    `EnterpriseUpdateBudget.BudgetProductSKU` are removed because the
    "Update a budget" request schema no longer has them.
    - refactor!: Add `SetThreadSubscriptionRequest` and
    `SetRepositorySubscriptionRequest` and pass them by value
    ([#&#8203;4707](https://redirect.github.com/google/go-github/issues/4707))
    `ActivityService.SetThreadSubscription` now takes a
    `SetThreadSubscriptionRequest` by value and
    `ActivityService.SetRepositorySubscription` now takes a
    `SetRepositorySubscriptionRequest` by value instead of `*Subscription`.
    - refactor!: Rename `ChecksService` `...Options` body types to
    `...Request` and `SetCheckSuitePreferences` to
    `UpdateCheckSuitePreferences`
    ([#&#8203;4704](https://redirect.github.com/google/go-github/issues/4704))
    `CreateCheckRunOptions`, `UpdateCheckRunOptions`,
    `CheckSuitePreferenceOptions`, and `CreateCheckSuiteOptions` are renamed
    to `CreateCheckRunRequest`, `UpdateCheckRunRequest`,
    `UpdateCheckSuitePreferencesRequest`, and `CreateCheckSuiteRequest`;
    `ChecksService.SetCheckSuitePreferences` is renamed to
    `ChecksService.UpdateCheckSuitePreferences`;
    `UpdateCheckRunRequest.Name` is now `*string`;
    `CreateCheckSuiteRequest.HeadBranch` is removed;
    `AutoTriggerCheck.AppID` is now `int64` and `AutoTriggerCheck.Setting`
    is now `bool`.
    - refactor!: Rename `InstallationTokenOptions` to
    `CreateInstallationTokenRequest`, pass it by value, and remove
    `CreateInstallationTokenListRepos`
    ([#&#8203;4700](https://redirect.github.com/google/go-github/issues/4700))
    `InstallationTokenOptions` is renamed to
    `CreateInstallationTokenRequest` and
    `AppsService.CreateInstallationToken` now takes it by value;
    `AppsService.CreateInstallationTokenListRepos` and
    `InstallationTokenListRepoOptions` are removed in favor of
    `AppsService.CreateInstallationToken`, whose
    `CreateInstallationTokenRequest.RepositoryIDs` now uses `omitzero` so an
    empty slice is sent as `[]`.
    - refactor!: Add `ProvisionAndInviteSCIMUserRequest` and pass it by
    value to `ProvisionAndInviteSCIMUser`
    ([#&#8203;4697](https://redirect.github.com/google/go-github/issues/4697))
    `SCIMService.ProvisionAndInviteSCIMUser` now takes a
    new `ProvisionAndInviteSCIMUserRequest` by value instead of
    `*SCIMUserAttributes`.
    - refactor!: Rename `UpdateDefaultSetupConfigurationOptions` to
    `UpdateDefaultSetupConfigurationRequest` and pass it by value
    ([#&#8203;4694](https://redirect.github.com/google/go-github/issues/4694))
    `UpdateDefaultSetupConfigurationOptions` is renamed to
    `UpdateDefaultSetupConfigurationRequest` and is passed by value to
    `CodeScanningService.UpdateDefaultSetupConfiguration`; its `State` field
    is now `*string`.
    - refactor!: Pass workflow settings by value
    ([#&#8203;4679](https://redirect.github.com/google/go-github/issues/4679))
    Callers must use `WorkflowsPermissionsRequest` values
    instead of `*WorkflowsPermissionsOpt`.
    - feat!: Add Copilot content exclusion set and enterprise endpoints
    ([#&#8203;4675](https://redirect.github.com/google/go-github/issues/4675))
    `CopilotOrganizationContentExclusionDetails` is renamed
    to `CopilotContentExclusionDetails`.
    - refactor!: Rename `CodeScanningAlertState` and `DependabotAlertState`
    to `...Request` and pass them by value
    ([#&#8203;4617](https://redirect.github.com/google/go-github/issues/4617))
    `CodeScanningAlertState` and `DependabotAlertState` are
    renamed to `UpdateCodeScanningAlertRequest` and
    `UpdateDependabotAlertRequest` and are passed by value to
    `CodeScanningService.UpdateAlert` and `DependabotService.UpdateAlert`;
    their `State` fields are now `*string`.
    - feat!: Add token source for generic auth logic
    ([#&#8203;4637](https://redirect.github.com/google/go-github/issues/4637))
    `BasicAuthTransport`,
    `UnauthenticatedRateLimitedTransport` & `WithHTTPClient` have been
    removed as they do not fit with the required behaviour to only
    authenticate requests for specific endpoints. `CheckRedirect` and `Jar`
    are no longer supported.
    - refactor!: Split `CreateOrUpdateIssueTypesOptions` into
    `CreateIssueTypeRequest` and `UpdateIssueTypeRequest` and pass by value
    ([#&#8203;4615](https://redirect.github.com/google/go-github/issues/4615))
    `CreateOrUpdateIssueTypesOptions` is split into
    `CreateIssueTypeRequest` and `UpdateIssueTypeRequest`;
    `OrganizationsService.CreateIssueType` and `UpdateIssueType` now take
    them by value; `IsPrivate` is removed.

### Bug Fixes

* **deps:** update module github.com/google/go-github/v93 to v94 ([#60](https://github.com/compliance-framework/plugin-github-settings/issues/60)) ([b4508f9](https://github.com/compliance-framework/plugin-github-settings/commit/b4508f971b34e42323772221e07cd8a024d0c65b))

## [0.9.0](https://github.com/compliance-framework/plugin-github-settings/compare/v0.8.1...v0.9.0) (2026-12-30)


### Features

* add base_url, and test the plugin against the emulator ([#52](https://github.com/compliance-framework/plugin-github-settings/issues/52)) ([7cd1ab9](https://github.com/compliance-framework/plugin-github-settings/commit/7cd1ab9d61d63e07a81fe4c7d13221d364a46107))


### Bug Fixes

* collect default security configurations and read SSO from GraphQL ([#47](https://github.com/compliance-framework/plugin-github-settings/issues/47)) ([29779dd](https://github.com/compliance-framework/plugin-github-settings/commit/29779dd6ac8bfeec64b76af846461c7a61f68093))
* **deps:** bump agent to v0.10.0 ([#46](https://github.com/compliance-framework/plugin-github-settings/issues/46)) ([c995555](https://github.com/compliance-framework/plugin-github-settings/commit/c9955559eec93580f2c34e5a29e7e86764c5c8b8))
* **deps:** update security fixes (gomod) [security] ([#44](https://github.com/compliance-framework/plugin-github-settings/issues/44)) ([728f6b8](https://github.com/compliance-framework/plugin-github-settings/commit/728f6b89c7269549b8daf8628d2d909bc79b5f56))
* don't report public members as owners ([#50](https://github.com/compliance-framework/plugin-github-settings/issues/50)) ([8860110](https://github.com/compliance-framework/plugin-github-settings/commit/886011089432d57df6c4d0e2eb07e101a1811312))
* leave teams out when they can't be read ([#51](https://github.com/compliance-framework/plugin-github-settings/issues/51)) ([7b8e1a5](https://github.com/compliance-framework/plugin-github-settings/commit/7b8e1a582d3e4383735b3004cc0eccba7728f8c8))
* report the organization settings that GitHub leaves out ([#57](https://github.com/compliance-framework/plugin-github-settings/issues/57)) ([80c8576](https://github.com/compliance-framework/plugin-github-settings/commit/80c85769886d8a35dd61beddec7ee9f9c3de60d3))

## [0.8.1](https://github.com/compliance-framework/plugin-github-settings/compare/v0.8.0...v0.8.1) (2026-12-02)


### Bug Fixes

* **deps:** bump agent to v0.9.7 ([#42](https://github.com/compliance-framework/plugin-github-settings/issues/42)) ([23c005d](https://github.com/compliance-framework/plugin-github-settings/commit/23c005d382ec1db5a97b99cf1b849f50b1f70890))
* **deps:** update module golang.org/x/oauth2 to v0.38.0 ([#41](https://github.com/compliance-framework/plugin-github-settings/issues/41)) ([23ea2d4](https://github.com/compliance-framework/plugin-github-settings/commit/23ea2d4ba82553bc50694773a78a816fe8df4af0))
* **deps:** update security fixes (gomod) [security] ([#39](https://github.com/compliance-framework/plugin-github-settings/issues/39)) ([d18f5b8](https://github.com/compliance-framework/plugin-github-settings/commit/d18f5b89c7dfa3441baf682709388f691f0e97ff))

## [0.8.0](https://github.com/compliance-framework/plugin-github-settings/compare/v0.7.0...v0.8.0) (2026-11-02)


### Features

* GitHub App authentication ([#33](https://github.com/compliance-framework/plugin-github-settings/issues/33)) ([67a1f3e](https://github.com/compliance-framework/plugin-github-settings/commit/67a1f3e9e53c5a31640c32a947d75fba6c5783b0))


### Bug Fixes

* **deps:** build with the go1.26.10 toolchain so Renovate can ship Go security fixes ([#35](https://github.com/compliance-framework/plugin-github-settings/issues/35)) ([9ec6142](https://github.com/compliance-framework/plugin-github-settings/commit/9ec614269ac4364f9f174591307cacec9336f20a))
* **deps:** bump agent to v0.9.6 ([#38](https://github.com/compliance-framework/plugin-github-settings/issues/38)) ([9a9f25c](https://github.com/compliance-framework/plugin-github-settings/commit/9a9f25c36b49b97f0641727bb344c714c4b6ef77))

## [0.7.0](https://github.com/compliance-framework/plugin-github-settings/compare/v0.6.0...v0.7.0) (2026-10-28)


### ⚠ BREAKING CHANGES

* **deps:** `UsersService.Unsuspend` now takes an `UnsuspendUserRequest` body argument.
    - refactor!: Pass repository creation by value
    ([#&#8203;4616](https://redirect.github.com/google/go-github/issues/4616))
    `RepositoriesService.Create` now requires a
    `CreateRepositoryRequest` value instead of a `*Repository`.
    - refactor!: Rename `LockIssueOptions`,
    `PullRequestBranchUpdateOptions`, and `UserSuspendOptions` to
    `...Request` and pass them by value
    ([#&#8203;4612](https://redirect.github.com/google/go-github/issues/4612))
    `LockIssueOptions`, `PullRequestBranchUpdateOptions`,
    and `UserSuspendOptions` are renamed to `LockIssueRequest`,
    `UpdatePullRequestBranchRequest`, and `SuspendUserRequest` and are
    passed by value to `IssuesService.Lock`,
    `PullRequestsService.UpdateBranch`, and `UsersService.Suspend`;
    `LockIssueRequest.LockReason` is now `*string`.
    - refactor!: Pass the Projects v2 item body types by value and rename
    them to `...Request`
    ([#&#8203;4609](https://redirect.github.com/google/go-github/issues/4609))
    `AddProjectItemOptions` and `UpdateProjectItemOptions`
    are renamed to `AddProjectItemRequest` and `UpdateProjectItemRequest`
    and passed by value; `AddProjectItemRequest.Type` is no longer a
    pointer; `UpdateProjectItemOptions.Archived` is removed.
    - refactor!: Rename `RepositoryCreateForkOptions` and
    `RepositoryAddCollaboratorOptions` to `...Request` and pass them by
    value
    ([#&#8203;4607](https://redirect.github.com/google/go-github/issues/4607))
    `RepositoryCreateForkOptions` and
    `RepositoryAddCollaboratorOptions` are renamed to `CreateForkRequest`
    and `AddCollaboratorRequest`; `RepositoriesService.CreateFork` and
    `RepositoriesService.AddCollaborator` now take them by value instead of
    by pointer; `CreateForkRequest.Organization`, `CreateForkRequest.Name`,
    `CreateForkRequest.DefaultBranchOnly` and
    `AddCollaboratorRequest.Permission` are now pointers.
    - refactor!: Pass the Teams body types by value and rename them to
    `...Request`
    ([#&#8203;4606](https://redirect.github.com/google/go-github/issues/4606))
    `TeamAddTeamMembershipOptions`,
    `TeamAddTeamRepoOptions` and `TeamProjectOptions` are renamed to
    `AddTeamMembershipRequest`, `AddTeamRepoRequest` and
    `AddTeamProjectRequest`; `TeamsService.AddTeamMembershipByID`,
    `AddTeamMembershipBySlug`, `AddTeamRepoByID`, `AddTeamRepoBySlug`,
    `AddTeamProjectByID` and `AddTeamProjectBySlug` now take them by value
    instead of by pointer; `AddTeamMembershipRequest.Role` and
    `AddTeamRepoRequest.Permission` are now `*string`.
    - refactor!: Pass the secret scanning body types by value and rename
    them to `...Request`
    ([#&#8203;4548](https://redirect.github.com/google/go-github/issues/4548))
    `SecretScanningAlertUpdateOptions` and
    `SecretScanningPatternConfigsUpdateOptions` are renamed to
    `UpdateSecretScanningAlertRequest` and
    `UpdateSecretScanningPatternConfigsRequest`;
    `SecretScanningService.UpdateAlert`, `UpdatePatternConfigsForEnterprise`
    and `UpdatePatternConfigsForOrg` now take them by value;
    `UpdateSecretScanningAlertRequest.State` is now `*string`.
    - fix!: Match request body fields to the OpenAPI schemas
    ([#&#8203;4581](https://redirect.github.com/google/go-github/issues/4581))
    Many required request body fields are now passed by
    value.
    - fix!: Send credentials only to configured origins
    ([#&#8203;4564](https://redirect.github.com/google/go-github/issues/4564))
    Credentials are sent only to a client's configured API
    and upload origins — every other destination, including a redirect hop,
    goes out unauthenticated. A request body aimed outside those origins is
    refused. `BasicAuthTransport` and `UnauthenticatedRateLimitedTransport`
    gained `AllowedOrigins`, which GitHub Enterprise users must set.
    - refactor!: Pass org invitation requests by value
    ([#&#8203;4551](https://redirect.github.com/google/go-github/issues/4551))
    `OrganizationsService.CreateOrgInvitation` now takes
    `CreateOrgInvitationRequest` (by value);
    `CreateOrgInvitationRequest.TeamID` is now `TeamIDs`.

### Bug Fixes

* **deps:** bump agent to v0.9.3, workflows to v1.7.0 ([#28](https://github.com/compliance-framework/plugin-github-settings/issues/28)) ([ffc5683](https://github.com/compliance-framework/plugin-github-settings/commit/ffc5683c3f361644ac19c36e0bc84e4136f88aaf))
* **deps:** bump agent to v0.9.4 ([#32](https://github.com/compliance-framework/plugin-github-settings/issues/32)) ([3550b30](https://github.com/compliance-framework/plugin-github-settings/commit/3550b3068c9acde2c01f8fca116f34eab94e25f5))
* **deps:** update module github.com/google/go-github/v71 to v93 ([#31](https://github.com/compliance-framework/plugin-github-settings/issues/31)) ([f1fb43e](https://github.com/compliance-framework/plugin-github-settings/commit/f1fb43e098f773c2a5919e98f00ff164718efdd5))
* **deps:** update module github.com/hashicorp/go-plugin to v1.8.0 ([#30](https://github.com/compliance-framework/plugin-github-settings/issues/30)) ([d6e9177](https://github.com/compliance-framework/plugin-github-settings/commit/d6e9177f36e53d66177e03f005dc928f2a4ca69d))

## [0.6.0](https://github.com/compliance-framework/plugin-github-settings/compare/v0.5.0...v0.6.0) (2026-10-14)


### Features

* pass policy data to policy evaluation and depend on agent v0.8.0-rc4 ([f1e87c5](https://github.com/compliance-framework/plugin-github-settings/commit/f1e87c562943cfe67ebb62aa972655ad315dfbc5))


### Bug Fixes

* **deps:** bump agent to v0.9.2 ([#27](https://github.com/compliance-framework/plugin-github-settings/issues/27)) ([38440ba](https://github.com/compliance-framework/plugin-github-settings/commit/38440baf0db779216d28a9ccb4db0d3bd1e99f5b))
* **deps:** bump compliance-framework/agent to v0.9.1 ([#16](https://github.com/compliance-framework/plugin-github-settings/issues/16)) ([8c3e37d](https://github.com/compliance-framework/plugin-github-settings/commit/8c3e37d2184edc1a441e834f6a5e11658271bd61))
* **deps:** update security fixes (gomod) [security] ([#26](https://github.com/compliance-framework/plugin-github-settings/issues/26)) ([9e0b390](https://github.com/compliance-framework/plugin-github-settings/commit/9e0b3907cd2419408384ee507c064ca42eaa4cba))
