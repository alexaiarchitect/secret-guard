# shellcheck shell=bash
# Build the fixture project the hook case tables run against (their "cwd"). Sourced by tests/run_hook_cases.sh.
#
# It is created at run time in a temporary directory because the repository must never contain files named .env,
# *.key and so on (tests/test_scaffold.py forbids them). The secret files hold only FAKE_ENV_VALUE from fakes.sh.
# Sweeps (grep -r, find -exec), glob expansion (cat .e*) and symlink checks need these files to exist.

sg_make_project() {
  local p=$1
  mkdir -p "$p/app" "$p/secrets" "$p/src" "$p/docs" "$p/.claude" "$p/scripts" "$p/venv/bin"
  printf 'STRIPE_SECRET_KEY=%s\n' "$FAKE_ENV_VALUE" >"$p/.env"
  printf 'STRIPE_SECRET_KEY=%s\n' "$FAKE_ENV_VALUE" >"$p/.env.local"
  printf 'STRIPE_SECRET_KEY=%s\n' "$FAKE_ENV_VALUE" >"$p/app/.env"
  printf 'STRIPE_SECRET_KEY=%s\n' "$FAKE_ENV_VALUE" >"$p/secrets/x"
  printf 'STRIPE_SECRET_KEY=\nAPI_URL=\n' >"$p/.env.example"
  printf 'export STRIPE_SECRET_KEY=%s\n' "$FAKE_ENV_VALUE" >"$p/.envrc"
  printf 'export const env = {};\n' >"$p/src/env.ts"
  printf '// TODO: read process.env.API_URL\nexport const a = 1;\n' >"$p/src/app.ts"
  printf 'export const keys = [];\n' >"$p/src/keys.ts"
  printf '# Demo project\n' >"$p/README.md"
  printf '{"name":"demo","scripts":{"test":"echo ok"}}\n' >"$p/package.json"
  printf '{"permissions":{"deny":[]}}\n' >"$p/.claude/settings.json"
  printf '# activate\n' >"$p/venv/bin/activate"
  printf 'node_modules\n' >"$p/.gitignore"
  ln -s .env "$p/envlink"
  ln -s secrets "$p/cfgdir"
  ln "$p/.env" "$p/hardlink_env"
  # folders whose names look like options (find/grep option injection, F2)
  mkdir -p -- "$p/-x" "$p/-delete"
  printf 'STRIPE_SECRET_KEY=%s\n' "$FAKE_ENV_VALUE" >"$p/-x/.env"
}
