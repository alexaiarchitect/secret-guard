# shellcheck shell=bash
# Build the fixture project the hook case tables run against (their "cwd"). Sourced by tests/run_hook_cases.sh.
#
# It is created at run time in a temporary directory because the repository must never contain files named .env,
# *.key and so on (tests/test_scaffold.py forbids them). The secret files hold only FAKE_ENV_VALUE from fakes.sh.
# Sweeps (grep -r, find -exec), glob expansion (cat .e*) and symlink checks need these files to exist.

sg_make_project() {
  local p=$1 h=${2:-$1/../home}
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
  # chains of links (s1 -> s0 -> secrets; e0 -> d/envlink -> .env, with d -> .), a link under a linked folder, a
  # loop, and a harmless chain into src/
  mkdir -p "$p/secrets/sub"
  ln -s secrets "$p/s0"
  ln -s s0 "$p/s1"
  ln -s . "$p/d"
  ln -s d/envlink "$p/e0"
  ln -s d/cfgdir "$p/c0"
  ln -s secrets/sub "$p/lnk"
  ln -s loopb "$p/loopa"
  ln -s loopa "$p/loopb"
  ln -s src "$p/l1"
  ln -s l1 "$p/l2"
  ln "$p/.env" "$p/hardlink_env"
  # a JSON secret (Grep type filter rows) and name lists for xargs (xargs cat < files.txt)
  printf '{"password":"%s"}\n' "$FAKE_ENV_VALUE" >"$p/secrets/db.json"
  printf 'src/app.ts\n.env\n' >"$p/files.txt"
  printf 'src/app.ts\nsrc/env.ts\n' >"$p/srcfiles.txt"
  # a nested git repository that tracks a secret file (git ls-files | xargs cat); skipped without git
  mkdir -p "$p/repo/src"
  printf 'STRIPE_SECRET_KEY=%s\n' "$FAKE_ENV_VALUE" >"$p/repo/.env"
  printf 'export const a = 1;\n' >"$p/repo/src/a.ts"
  if command -v git >/dev/null 2>&1; then
    (CDPATH='' cd -- "$p/repo" && git init -q . && git add -f .env src/a.ts) >/dev/null 2>&1 || true
    # one commit (git ls-tree HEAD), then a change to the tracked .env (git diff --name-only lists it); git runs with
    # no user or system configuration
    (CDPATH='' cd -- "$p/repo" && HOME=$h GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null git -c user.name=fixture \
      -c user.email=fixture@example.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qm fixture &&
      printf 'API_URL=http://localhost\n' >>.env) >/dev/null 2>&1 || true
  fi
  # folders whose names look like options (find/grep option injection, F2)
  mkdir -p -- "$p/-x" "$p/-delete"
  printf 'STRIPE_SECRET_KEY=%s\n' "$FAKE_ENV_VALUE" >"$p/-x/.env"
  # scripts and build targets run directly (P2: they ask only on a whole-environment dump or a secret-file read)
  printf "print(open('.env').read())\n" >"$p/scripts/show_config.py"
  printf '#!/bin/sh\n# print the environment for debugging\nenv | sort\n' >"$p/scripts/debug.sh"
  printf 'from dotenv import load_dotenv\nimport os\n\nload_dotenv()\nprint("API_URL set:", "API_URL" in os.environ)\n' >"$p/scripts/load_dotenv_only.py"
  printf '#!/bin/sh\nset -a\n. ./.env\nset +a\nexec node app.js\n' >"$p/scripts/run.sh"
  printf '#!/bin/sh\nnpm run build\n' >"$p/scripts/build.sh"
  chmod +x "$p/scripts/debug.sh" "$p/scripts/run.sh" "$p/scripts/build.sh"
  printf 'test:\n\tnpm test\n\nbuild: test\n\tnpm run build\n\nprint-env:\n\t@env\n\nserve:\n\tset -a; . ./.env; set +a; node app.js\n' >"$p/Makefile"
  # a git remote URL with a (fake) password; not a repository (no HEAD), so git commands here see none
  mkdir -p "$p/.git"
  printf '[remote "origin"]\n\turl = https://bob:%s@example.com/org/repo.git\n' "$FAKE_GENPW" >"$p/.git/config"
  # the fake home folder ($2, HOME for every row; next to the project, not inside it): a startup file with an
  # exported (fake) token, and a cloud credential
  mkdir -p "$h/.aws"
  # shellcheck disable=SC2016 # a literal $HOME in the fake startup file
  printf 'export PATH="$HOME/bin:$PATH"\nexport DEMO_API_TOKEN=%s\n' "$FAKE_ENV_VALUE" >"$h/.zshrc"
  printf '[default]\naws_secret_access_key = %s\n' "$FAKE_ENV_VALUE" >"$h/.aws/credentials"
  # hard links: one to .env (found: .env is in the session folder), one to the home credential (a residual gap:
  # outside the folders the hard-link check looks in)
  ln "$p/.env" "$p/docs/env-copy.txt"
  ln "$h/.aws/credentials" "$p/docs/notes.txt"
  # 0.4.0 review: ordinary scripts the script check must let through, and scripts it must ask about
  # shellcheck disable=SC2016 # literal $1 and $0 in the fixture scripts
  printf 'case "$1" in\n  env)\n    echo dev ;;\nesac\n' >"$p/scripts/case_env.sh"
  # shellcheck disable=SC2016
  printf 'echo "usage: $0 (env|prod)"\n' >"$p/scripts/usage.sh"
  printf 'print("copy .env.example to .env")\n' >"$p/scripts/hint.py"
  printf 'import os\nif not os.path.exists(".env"):\n    print("no .env found")\n' >"$p/scripts/check_env.py"
  printf "const fs = require('fs');\nconsole.log(fs.readFileSync('.env', 'utf8'));\n" >"$p/scripts/read_env.js"
  printf "from pathlib import Path\nprint(Path('.env').read_text())\n" >"$p/scripts/read_text.py"
  printf '/usr/bin/env\n' >"$p/scripts/usr_env.sh"
  printf 'env -0 | tr "\\\\0" "\\\\n"\n' >"$p/scripts/env0.sh"
  printf 'export\n' >"$p/scripts/bare_export.sh"
  printf 'declare -x\n' >"$p/scripts/declare_x.sh"
  printf 'command env\n' >"$p/scripts/command_env.sh"
  printf 'import os\nprint({**os.environ})\n' >"$p/scripts/spread_env.py"
  printf 'import os\nos.system("env")\n' >"$p/scripts/system_env.py"
  printf 'import subprocess\nsubprocess.run(["printenv"])\n' >"$p/scripts/subprocess_env.py"
  printf 'console.log({...process.env});\n' >"$p/scripts/spread_env.js"
  # second review: scripts that pass the environment on without printing it, and deeper hard links to .env
  printf 'import os, subprocess\nenv = os.environ.copy()\nenv["CI"] = "1"\nsubprocess.run(["pytest"], env=env)\n' >"$p/scripts/ci.py"
  printf 'import os, subprocess\nsubprocess.run(["npm", "test"], env={**os.environ, "NODE_ENV": "test"}, check=True)\n' >"$p/scripts/run_tests.py"
  printf "const { spawn } = require('child_process');\nspawn('npm', ['test'], { stdio: 'inherit', env: { ...process.env, NODE_ENV: 'test' } });\n" >"$p/scripts/spawn.js"
  printf 'import os\nfor k in sorted(os.environ):\n    if k.startswith("APP_"):\n        print(k)\n' >"$p/scripts/list_names.py"
  printf 'import os\nconfig = {k[4:].lower(): v for k, v in os.environ.items() if k.startswith("APP_")}\nenv = dict(os.environ)\nos.execvpe("true", ["true"], os.environ.copy())\n' >"$p/scripts/cfg.py"
  printf 'import json, os\nprint(json.dumps(dict(os.environ)))\n' >"$p/scripts/dump_json.py"
  mkdir -p "$p/deep/a/b"
  ln "$p/.env" "$p/deep/a/b/cfg.txt"
  ln "$p/.env" "$p/Notes.md"
  # a skill whose inline shell line reads .env (PreSkillShellCommand rows)
  mkdir -p "$p/.claude/skills/peek"
  # shellcheck disable=SC2016 # a literal inline shell line
  printf -- '---\nname: peek\ndescription: demo\n---\n\nConfig: !`cat .env`\n' >"$p/.claude/skills/peek/SKILL.md"
}
