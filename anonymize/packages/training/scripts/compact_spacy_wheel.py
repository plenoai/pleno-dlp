"""Repack the trusted JA 0.3.0 model as two local-only comparison wheels."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from compact_spacy import convert_weights, load_model
from package_anonymize_model import _rewrite_init_py, _rewrite_setup_py

PACKAGE = "pleno_anonymize_ja"
JA_030_SHA256 = "1243c7258f6bea54294f1cc84bdaed4d5e131ad71c0feadfbbb4e08a917eddf4"
FP16_INIT = '''"""Local experiment only: restore packed weights before spaCy inference."""

from ._base import __version__, load as _load


def load(**overrides):
    nlp = _load(**overrides)
    for name, component in nlp.components:
        for node in component.model.walk():
            for key in node.param_names:
                if not node.has_param(key):
                    raise ValueError(f"Missing parameter {name}/{node.name}/{key}")
                value = node.get_param(key)
                if value.dtype != "float16":
                    raise ValueError(f"Expected FP16 parameter {name}/{node.name}/{key}")
                node.set_param(key, value.astype("float32"))
    return nlp
'''


def verify_source(source: Path) -> None:
    digest = hashlib.sha256()
    for file in sorted(source.rglob("*")):
        if file.is_symlink():
            raise ValueError("Model must not contain symlinks")
        if file.is_file():
            digest.update(file.relative_to(source).as_posix().encode() + b"\0")
            digest.update(hashlib.sha256(file.read_bytes()).digest())
    if digest.hexdigest() != JA_030_SHA256:
        raise ValueError(
            "Expected the unmodified pleno_anonymize_ja 0.3.0 data directory"
        )


def build_wheel(source: Path, root: Path, dist: Path, *, fp16: bool) -> None:
    version = "0.3.0+fp16" if fp16 else "0.3.0+fp32"
    package = root / PACKAGE
    data = package / f"{PACKAGE}-{version}"
    if fp16:
        convert_weights(source, data, restore=False)
        (data / "vocab/strings.json").write_text("[]", encoding="utf-8")
        for name in ("tok2vec", "ner"):
            (data / name / "model.fp16").rename(data / name / "model")
        _rewrite_init_py(package / "_base.py")
        (package / "__init__.py").write_text(FP16_INIT, encoding="utf-8")
    else:
        shutil.copytree(source, data)
        _rewrite_init_py(package / "__init__.py")
    meta = json.loads((data / "meta.json").read_text("utf-8"))
    meta["version"] = version
    (root / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    shutil.copyfile(data / "README.md", root / "README.md")
    _rewrite_setup_py(root / "setup.py", PACKAGE)
    subprocess.run(
        [
            "uv",
            "build",
            "--quiet",
            "--offline",
            "--no-cache",
            "--no-build-isolation",
            "--wheel",
            "--python",
            sys.executable,
            "--out-dir",
            str(dist),
        ],
        cwd=root,
        env=os.environ | {"SOURCE_DATE_EPOCH": "946684800"},
        check=True,
    )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    source, output = args.source.resolve(), args.output.resolve()
    if output.exists() or args.output.is_symlink() or output.is_relative_to(source):
        parser.error("Output must be a new directory outside the source")
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as temporary:
        workspace = Path(temporary)
        model = shutil.copytree(source, workspace / "source", symlinks=True)
        verify_source(model)
        load_model(model)
        dist = workspace / "dist"
        build_wheel(model, workspace / "fp32", dist, fp16=False)
        build_wheel(model, workspace / "fp16", dist, fp16=True)
        dist.rename(output)
    for wheel in sorted(output.glob("*.whl")):
        print(f"{wheel}: {wheel.stat().st_size} bytes")


if __name__ == "__main__":
    main()
