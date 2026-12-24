"""Auto-download of spaCy NER model wheels.

Model wheels are too large to ship inside the package, so they are pulled on
demand from Hugging Face the first time a language is requested. After
install they live in the active interpreter's site-packages and are loadable
via ``spacy.load(<name>)``.
"""

from __future__ import annotations

import hashlib
import importlib
import importlib.util
import logging
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Literal, NamedTuple

logger = logging.getLogger("pleno_anonymize")

Language = Literal["ja", "en"]


# Pinned model URLs mirror the server's Dockerfile. Bumping a model means
# bumping this dict — never read pleno-anonymize-server's Dockerfile at
# runtime, the SDK must work standalone.
#
# Each URL names a Hugging Face commit, and install() checks the digest before
# pip or uv sees the file, so a changed branch or file cannot be installed.
class ModelWheel(NamedTuple):
    url: str
    sha256: str


MODEL_WHEELS: dict[str, ModelWheel] = {
    # 0.3.0 = iter10 データ (org_boundary/hard-negative 済み 28k docs) +
    # Faker ja_JP 合成 10k を統合再訓練。凍結ベンチ v0.4.0 / v0.13.0-held-out
    # の両方で出荷 0.2.0 を上回る (実測は experiments/log.jsonl 参照)。
    "pleno_anonymize_ja": ModelWheel(
        "https://huggingface.co/plenoai/pleno_anonymize_ja/resolve/95644521bc48cd997026515fd88325a9da8c0cf1/pleno_anonymize_ja-0.3.0-py3-none-any.whl",
        "ad802f015cb1d7920c6f000981cce3a4d9071d75b8ad01749f02288b3db4cc70",
    ),
    # 0.3.0 = license-clean synthetic retrain (Faker component-granularity
    # spans + LLM-generated docs, ~25MB wheel). pii-masking-300k EN F1
    # 0.32→0.58 together with the Presidio taxonomy mapping fix; the
    # benchmark dataset itself is never trained on (AI4Privacy license).
    "pleno_anonymize_en": ModelWheel(
        "https://huggingface.co/plenoai/pleno_anonymize_en/resolve/71fc0b0d84f43bc847b4e2e33595391aab8110e1/pleno_anonymize_en-0.3.0-py3-none-any.whl",
        "5847f709941aef725be58ae2e439d42df014377658f89fb62f88b264c6563279",
    ),
}

LANGUAGE_TO_MODEL: dict[Language, str] = {
    "ja": "pleno_anonymize_ja",
    "en": "pleno_anonymize_en",
}


def model_for(language: Language) -> str:
    if language not in LANGUAGE_TO_MODEL:
        raise ValueError(f"unsupported language: {language!r}")
    return LANGUAGE_TO_MODEL[language]


def is_installed(model_name: str) -> bool:
    return importlib.util.find_spec(model_name) is not None


def _pip_works() -> bool:
    # `find_spec("pip")` lies inside uvx-managed envs: a stale `pip*.dist-info`
    # makes the spec discoverable even though the module fails to import
    # (`No module named pip`). Actually invoke pip to confirm.
    try:
        subprocess.run(
            [sys.executable, "-m", "pip", "--version"],
            check=True,
            capture_output=True,
        )
        return True
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False


def _install_command(wheel: str, *, quiet: bool = False) -> list[str]:
    if _pip_works():
        cmd = [sys.executable, "-m", "pip", "install", "--no-cache-dir"]
        if quiet:
            cmd.append("--quiet")
        cmd.append(wheel)
        return cmd

    uv = shutil.which("uv")
    if uv:
        cmd = [uv, "pip", "install", "--python", sys.executable]
        if quiet:
            cmd.append("--quiet")
        cmd.append(wheel)
        return cmd

    raise RuntimeError(
        "cannot install model wheel: neither pip nor uv is available in "
        f"{sys.executable}"
    )


def _download_verified(wheel: ModelWheel, directory: Path) -> Path:
    """Download ``wheel`` and return its path, or raise if the digest differs."""
    path = directory / wheel.url.rsplit("/", 1)[-1]
    digest = hashlib.sha256()
    with (
        urllib.request.urlopen(wheel.url, timeout=60) as response,
        path.open("wb") as file,
    ):
        while block := response.read(1 << 20):
            digest.update(block)
            file.write(block)
    if digest.hexdigest() != wheel.sha256:
        path.unlink()
        raise RuntimeError(
            f"sha256 mismatch for {wheel.url}: got {digest.hexdigest()}, "
            f"want {wheel.sha256}; the wheel was not installed"
        )
    return path


def install(model_name: str, *, quiet: bool = False) -> None:
    """Install a model wheel into the running interpreter."""
    if model_name not in MODEL_WHEELS:
        raise ValueError(f"unknown model: {model_name!r}")
    wheel = MODEL_WHEELS[model_name]
    with tempfile.TemporaryDirectory(prefix="pleno-anonymize-") as directory:
        path = _download_verified(wheel, Path(directory))
        logger.info("installing %s from %s", model_name, wheel.url)
        subprocess.run(_install_command(str(path), quiet=quiet), check=True)
    importlib.invalidate_caches()


def ensure(
    language: Language,
    *,
    auto_download: bool = True,
    quiet: bool = False,
) -> str | None:
    """Ensure the NER model for ``language`` is importable.

    Returns the model name on success, ``None`` if the model is missing and
    ``auto_download`` is False (callers fall back to tokenizer-only mode).
    """
    name = model_for(language)
    if is_installed(name):
        return name
    if not auto_download:
        return None
    install(name, quiet=quiet)
    return name
