# CI: GitHub Actions OIDC instead of stored cloud secrets

A cloud access key stored as a repository secret is a long-lived credential that every workflow with access to it can
leak. With OpenID Connect, the workflow asks GitHub for a short-lived signed token, and the cloud provider exchanges it
for temporary credentials, after checking which repository, branch or environment the token was issued to. Nothing
secret is stored in the repository.

Each job that needs this must be granted `id-token: write`; without it the job cannot request the token. Keep
`contents: read` (or whatever else the job needs) next to it, because setting `permissions` replaces the defaults.

The snippets were checked against each action's `action.yml` inputs on 2026-11-30; the commit SHAs are those of the
release tags named in the comments. They were not run. The one-time cloud-side setup (an identity provider and a
role or service account that trusts your repository) is in the provider pages listed under Sources.

## AWS

```yaml
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@45666896f5d8e0f10ae255413f3a4cdd03bdc8f5 # v6.3.1
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
          aws-region: eu-west-1
      - run: aws sts get-caller-identity
```

The role's trust policy should limit `token.actions.githubusercontent.com:sub` to your repository and branch or
environment, for example `repo:my-org/my-repo:ref:refs/heads/main`.

## Google Cloud (Workload Identity Federation)

```yaml
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: google-github-actions/auth@7c6bc770dae815cd3e89ee6cdf493a5fab2cc093 # v3.0.0
        with:
          workload_identity_provider: projects/123456789/locations/global/workloadIdentityPools/github/providers/my-repo
          service_account: deployer@my-project.iam.gserviceaccount.com
      - run: gcloud auth list
```

`service_account` is optional: without it the federated identity is used directly, if you granted it the roles.
Checkout runs before `auth` because the action writes a credentials file into the workspace.

## Azure

```yaml
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: azure/login@a641126d1b8aa4d1fa005f4f92df94a3a4c4c906 # v3.1.0
        with:
          client-id: ${{ vars.AZURE_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
      - run: az account show --query name -o tsv
```

The three ids identify the app registration or managed identity with a federated credential for your repository;
they are not secrets, so repository variables (`vars.*`) are enough.

## Habits that go with it

- Pin every action to a full commit SHA, with the version in a comment, and let Dependabot update the pins.
- In a workflow with several jobs, put `permissions` with `id-token: write` on the deploying job only, and keep the
  workflow's top-level `permissions` empty or read-only.
- Restrict the trust condition to a branch or a GitHub environment with required reviewers; a trust policy that
  accepts any branch of the repository lets any pull request branch deploy.
- After the switch, delete the old access-key secrets from the repository and revoke the keys at the provider.
- If Claude Code runs in the workflow on issues or pull requests, apply the Rule of Two: untrusted input, secrets and
  a way out never in the same job. See `untrusted-repos.md`.

Sources: https://docs.github.com/en/actions/concepts/security/openid-connect;
https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws;
https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-google-cloud-platform;
https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-azure;
https://github.com/aws-actions/configure-aws-credentials, https://github.com/google-github-actions/auth and
https://github.com/Azure/login (inputs from each `action.yml`, release tags as named above);
https://microsoft.com/en-us/security/blog/2026/06/05/securing-ci-cd-in-agentic-world-claude-code-github-action-case
(the Rule of Two).
