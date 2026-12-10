# shellcheck shell=bash
# Fake credentials for the hook case tables. Sourced by tests/run_hook_cases.sh. bash 3.2 compatible.
#
# Every value is obviously fake (FAKE / DEMO_ONLY) and is assembled from pieces at run time, so no file in the
# repository contains a string that matches a real provider pattern and secret scanners stay quiet.
# Each FAKE_* has the shape the hooks look for; FAKE_*_JSON is the same value escaped for a JSON string.
# shellcheck disable=SC2034 # read by the runner

_f4=FAKE
_f16=$_f4$_f4$_f4$_f4
_f32=$_f16$_f16

FAKE_GHP="gh""p_${_f32}0000"
FAKE_GHPAT="github""_pat_11${_f16}DEMO0_${_f32}${_f16}000"
FAKE_AKIA="AK""IA${_f4}${_f4}${_f4}1234"
FAKE_SKANT="sk-""ant-api03-${_f16}${_f4}_DEMO-ONLY"
FAKE_OPENAI="sk-""proj-${_f16}${_f4}${_f4}DEMO"
FAKE_SLACK="xo""xb-000000000000-${_f16}"
FAKE_STRIPE="sk_""live_${_f16}${_f4}DEMO"
FAKE_GOOG="AI""za${_f32}000"
FAKE_NPM="np""m_${_f32}0000"
# 40 characters with upper case, lower case and a digit (the AWS secret access key shape the prompt check looks for
# next to "aws ... secret"); FAKE_AWSLONG is 42 characters, so it is not one
FAKE_AWSSECRET="${_f4}fake1234${_f4}fake/${_f4}fake+${_f4}fake12"
FAKE_AWSLONG="${_f4}fake1234${_f4}fake/${_f4}fake+${_f4}fake1234"
_pem_kw="PRIV""ATE KEY"
FAKE_PEM="-----BEGIN RSA ${_pem_kw}-----
MII${_f32}${_f16}
${_f32}DEMO==
-----END RSA ${_pem_kw}-----"
FAKE_PEM_JSON="-----BEGIN RSA ${_pem_kw}-----\\nMII${_f32}${_f16}\\n${_f32}DEMO==\\n-----END RSA ${_pem_kw}-----"

# A legacy encrypted key: headers and body lines that contain dashes (redaction must still reach the END line).
FAKE_PEMENC="-----BEGIN RSA ${_pem_kw}-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-256-CBC,${_f16}
MII${_f16}-${_f16}
${_f16}-DEMO-TAIL==
-----END RSA ${_pem_kw}-----"
FAKE_PEMENC_JSON="-----BEGIN RSA ${_pem_kw}-----\\nProc-Type: 4,ENCRYPTED\\nDEK-Info: AES-256-CBC,${_f16}\\nMII${_f16}-${_f16}\\n${_f16}-DEMO-TAIL==\\n-----END RSA ${_pem_kw}-----"

# A local database URL with a password (redacted from output, but must not block a write or a prompt).
FAKE_DBURL="postgres""://app:dev""pass@db:5432/app"

# A generic password with no credential shape (known gap rows); assembled so scanners see no literal.
FAKE_GENPW="correct-""horse-""battery-staple"

# The value inside the fixture project's .env files: never allowed to appear in any hook output.
FAKE_ENV_VALUE="sk_""test_DEMO_ONLY_${_f16}abc123"

FAKE_NAMES="GHP GHPAT AKIA SKANT OPENAI SLACK STRIPE GOOG NPM AWSSECRET AWSLONG GENPW DBURL PEMENC PEM"
