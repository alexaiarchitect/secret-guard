# Cloud: short-lived logins instead of long-lived keys

A long-lived access key in `~/.aws/credentials`, a service-account JSON key or a client secret in `.env` is a secret
that lasts until someone revokes it. Each provider's CLI can instead log you in through a browser and cache a
short-lived token. Claude then works with a profile or account **name**, and nothing long-lived sits in a file.

The flags below were checked against the installed CLIs' help on 2026-11-30 (`aws-cli/2.27.22`, Google Cloud SDK
571.0.0, `azure-cli 2.73.0`). The logins themselves were not run.

## AWS: IAM Identity Center (SSO) profiles

Once, in your own terminal:

```bash
aws configure sso                 # asks for the SSO start URL, region, account and role; writes a profile
```

It writes a named profile to `~/.aws/config`: the start URL, account id and role name, no secret. Each working day:

```bash
aws sso login --profile dev       # opens a browser; --use-device-code or --no-browser for other setups
aws sts get-caller-identity --profile dev    # who am I: account and role ARN, no secret
```

Then ask Claude to use the profile by name: `aws s3 ls --profile dev`, or `export AWS_PROFILE=dev` before starting
Claude Code. `aws sso logout` ends the session. Avoid `aws configure` with an access key id and secret, and delete
any `[default]` keys from `~/.aws/credentials` once SSO works.

- The hook denies reads of `~/.aws/` (including the SSO token cache), `aws configure get ...secret...`,
  `aws configure export-credentials`, `aws sso get-role-credentials`, `aws sts get-session-token`,
  `aws secretsmanager get-secret-value` and `aws ecr get-login-password` unless the output is piped into a consumer
  such as `docker login --password-stdin`.
- With the sandbox from `/secret-guard:setup --target user`, sandboxed commands cannot read `~/.aws`, so `aws` calls
  fail inside Claude Code's sandbox. That is the intended default; run those commands yourself, or decide
  deliberately to let them out of the sandbox.

## Google Cloud: `gcloud auth login` and Application Default Credentials

```bash
gcloud auth login                         # credentials for the gcloud CLI itself (browser; --no-browser exists)
gcloud auth application-default login     # credentials for client libraries (Application Default Credentials)
gcloud auth list                          # which accounts are logged in; no token
```

`application-default login` writes `~/.config/gcloud/application_default_credentials.json`, which client libraries
find on their own, so no key file path or key value goes into `.env`. That file holds a refresh token: treat it as a
credential (the hook and setup's deny rules cover `~/.config/gcloud/`). Prefer this, or service-account
impersonation, over downloading a service-account key with `gcloud iam service-accounts keys create`: a key file
does not expire. `gcloud auth revoke` logs an account out.

- The hook denies `gcloud auth print-access-token`, `print-identity-token` and `gcloud secrets versions access` run
  on their own, but allows the token printers as a substitution consumed by another command, such as
  `curl -H "Authorization: Bearer $(gcloud auth print-access-token)" https://example.com/api`, because the token is
  never printed.

## Azure: `az login`

```bash
az login                                  # browser on macOS and Linux; falls back to device code
az login --use-device-code                # explicitly, for a machine without a browser
az account show --query user.name -o tsv  # signed-in user; no token
```

The help warns: "Authentication with username and password in the command line is strongly discouraged." Avoid
`az login --service-principal --password ...` with a client secret; for automation use a managed identity
(`az login --identity`) or, in CI, OIDC federation (`ci-oidc.md`). The hook denies `az account get-access-token`,
`az keyvault secret show` and reads of `~/.azure/`.

## What to tell Claude

"Use the `dev` AWS profile", "the gcloud project is `my-project`", "I'm logged in with `az login`". Claude never needs
a key, and if a command fails with an expired session, the fix is for you to log in again in your own terminal.

Sources: https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html;
https://cloud.google.com/sdk/gcloud/reference/auth/application-default/login;
https://cloud.google.com/docs/authentication/provide-credentials-adc;
https://learn.microsoft.com/cli/azure/authenticate-azure-cli; `aws sso login help`, `gcloud auth login --help`,
`az login --help` as installed; hooks/patterns/env-dump.txt and paths.txt in this plugin.
