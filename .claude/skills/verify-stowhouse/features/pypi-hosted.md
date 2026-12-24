# Hosted PyPI

A hosted PyPI repository accepts uploads from `uv publish` (and twine) and
serves them through the simple API (PEP 503 HTML, PEP 691 JSON) for `uv pip install`
and pip.

## Sub-features

- `pypi-publish` uploads an sdist and a wheel with a write token.
- `pypi-simple` lists the project and its files on the simple index.
- `pypi-install` installs the project into a clean venv with a read-only token.
- `pypi-authz` refuses an upload with the read-only token (403).

## How to get to it (user POV)

- `uv publish --publish-url $STOWHOUSE_URL/repository/pypi-internal/ --username token --password <token> dist/*`.
- `uv pip install --index-url http://token:<token>@127.0.0.1:<port>/repository/pypi-internal/simple/ <name>`.

## Driving it with uv

Preconditions:

- Baseline run loaded and `verify.sh doctor` passing.
- `uv` on PATH, and a Python interpreter that uv can find with `UV_PYTHON_DOWNLOADS=never`.
- `E=$STOWHOUSE_EVIDENCE/pypi-hosted; R=$STOWHOUSE_URL/repository/pypi-internal; mkdir -p "$E/work"`.
- Run every uv command with `HOME=$E/work UV_CACHE_DIR=$E/work/uv-cache UV_NO_CONFIG=1 UV_PYTHON_DOWNLOADS=never`.

- **Build.** Run `uv init --lib --name verify-hello "$E/work/lib"` and `uv build --directory "$E/work/lib"`. `$E/work/lib/dist/` holds one `.tar.gz` and one `.whl`.
- **Reader cannot upload.** Run `uv publish --publish-url "$R/" --username token --password "$STOWHOUSE_TOKEN_READER" "$E"/work/lib/dist/*`. Non-zero exit, and the output names `403`.
- **Upload.** Run the same command with `$STOWHOUSE_TOKEN_PUBLISHER`. Exit 0.
- **Simple index.** Run `curl -s -u "token:$STOWHOUSE_TOKEN_READER" "$R/simple/verify-hello/"`. The HTML lists both files with `#sha256=` fragments.
- **Install.** Run `uv venv "$E/work/venv"` and `uv pip install --python "$E/work/venv" --index-url "http://token:$STOWHOUSE_TOKEN_READER@${STOWHOUSE_URL#http://}/repository/pypi-internal/simple/" verify-hello`. Exit 0, and `Installed 1 package` appears in the output.
- **Proof.** Save each command with its output and exit code in `$E/steps.txt`. Also save `grep 'verify-hello' "$STOWHOUSE_AUDIT" > "$E/audit.jsonl"`, which has a `serve` line for principal `reader`.

## Gotchas

- `uv build` needs a Python. With `UV_PYTHON_DOWNLOADS=never` and no local
  interpreter it fails. Report that as an unmet precondition. Do not allow downloads.
- A project name is normalised (`verify_hello` and `verify-hello` are the same project). The simple path uses the normalised name.
- Uploading the same file again is refused (409) under the default `disable_redeploy`.
- pip and uv print only the `403` status for a refusal. The reason is in the audit log.
