"""Generates the Python client from the OpenAPI document.

usage: generate.py SPEC GENERATOR_YAML OUT_DIR

It runs openapi-python-client, of the environment this runs in, with each
warning an error: a warning is an operation or a type left out. What the
generator cannot do is left out here, by name, instead.
"""

import json
import os
import pathlib
import subprocess
import sys
import tempfile

from ruamel.yaml import YAML

# (path, method) of the operations the generated client does not have.
LEFT_OUT = [
    # The request's Content-Type says what the document is. The generator
    # picks one by the type of the body, which is the same for several.
    ("/api/v1/hosted/{repo}/sboms/{name}/{version}", "put"),
]


def main(spec: str, config: str, out: str) -> None:
    document = YAML(typ="safe").load(pathlib.Path(spec))
    for path, method in LEFT_OUT:
        del document["paths"][path][method]
    with tempfile.TemporaryDirectory() as tmp:
        reduced = pathlib.Path(tmp, "openapi.json")
        reduced.write_text(json.dumps(document))
        # The generator runs ruff by name, and this environment has it pinned.
        tools = pathlib.Path(sys.executable).parent
        subprocess.run(
            [
                tools / "openapi-python-client",
                "generate",
                "--fail-on-warning",
                "--meta=none",
                f"--path={reduced}",
                f"--config={config}",
                f"--output-path={out}",
            ],
            check=True,
            env={**os.environ, "PATH": os.pathsep.join([str(tools), os.environ.get("PATH", os.defpath)])},
        )


if __name__ == "__main__":
    main(*sys.argv[1:])
