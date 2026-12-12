"""Compare fresh spaCy processes on unique inputs using pii-server's wheel pins.

From anonymize/: uv run --locked --no-dev --package pleno-anonymize-server \
    python server/tests/test_pii_ner_benchmark.py
Opt into the network benchmark in anonymize CI with [ner-bench] in the PR title.
"""

import json
import os
import platform
import re
import subprocess
import sys
import tomllib
from collections import defaultdict
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[3]
CASES = {"short": (128, 1), "long": (16, 32)}
LANGUAGES = ("ja", "en")


def install_models(directory):
    source = (ROOT / "cmd/pleno-dlp/cmd/pii_server.go").read_text()
    wheels = re.findall(
        r'url:\s+"(https://huggingface\.co/plenoai/pleno_anonymize_(ja|en)/[^"\s]+\.whl)",'
        r'\s+sha256:\s+"([a-f0-9]{64})"',
        source,
    )
    if sorted(lang for _, lang, _ in wheels) != sorted(LANGUAGES):
        raise RuntimeError("Expected one CLI wheel pin for each language")
    requirements = "".join(
        f"pleno_anonymize_{lang} @ {url} --hash=sha256:{digest}\n"
        for url, lang, digest in wheels
    )
    lock = tomllib.loads((ROOT / "anonymize/uv.lock").read_text())
    (wheel,) = next(
        pkg["wheels"] for pkg in lock["package"] if pkg["name"] == "threadpoolctl"
    )
    requirements += f"threadpoolctl @ {wheel['url']} --hash={wheel['hash']}\n"
    print(requirements, flush=True)
    subprocess.run(
        [
            "uv",
            "pip",
            "install",
            "--target",
            directory,
            "--require-hashes",
            "--no-deps",
            "--no-cache",
            "-r",
            "-",
        ],
        input=requirements,
        text=True,
        check=True,
    )


def sentence(lang, index):
    if lang == "ja":
        name = ("山田太郎", "鈴木花子", "佐藤健一", "田中美咲")[index % 4]
        return f"受付番号{index:06d}の担当者は{name}です。東京都新宿区西新宿{index % 20 + 1}丁目に書類を送付しました。"
    name = ("John Smith", "Mary Taylor", "David Chen", "Emily Brown")[index % 4]
    return f"Ticket {index:06d}: {name} sent the documents to {index % 200 + 1} Main Street, Seattle, WA."


def sample(lang, start, lines):
    return "\n".join(sentence(lang, start + line) for line in range(lines))


def measure(directory, trial):
    sys.path.insert(0, directory)
    import spacy
    from threadpoolctl import threadpool_info

    results = {}
    for lang in LANGUAGES:
        pipeline = spacy.load(f"pleno_anonymize_{lang}")
        for length, (count, lines) in CASES.items():
            base = (trial + 1) * 10000 + lines * 1000
            for warmup in range(4):
                pipeline(sample(lang, warmup * lines, lines))
            elapsed = 0
            spans = []
            for index in range(count):
                text = sample(lang, base + index * lines, lines)
                start = perf_counter_ns()
                document = pipeline(text)
                elapsed += perf_counter_ns() - start
                spans.append(
                    [
                        (ent.start_char, ent.end_char, ent.label_)
                        for ent in document.ents
                    ]
                )
            results[f"{lang}/{length}"] = (elapsed / count / 1e6, spans)
    print(f"spaCy {spacy.__version__}, {threadpool_info()}", file=sys.stderr)
    print(json.dumps(results))


def compare(directory):
    timings = defaultdict(list)
    totals = defaultdict(int)
    env = os.environ.copy()
    for variable in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "GOTO_NUM_THREADS"):
        env.pop(variable, None)
    modes = {"default": env, "one": env | {"OPENBLAS_NUM_THREADS": "1"}}
    for trial in range(4):
        samples = {}
        for mode in reversed(modes) if trial % 2 else modes:
            output = subprocess.check_output(
                [sys.executable, __file__, directory, str(trial)], env=modes[mode]
            )
            samples[mode] = json.loads(output)
        for case, (baseline, spans) in samples["default"].items():
            tuned, candidate = samples["one"][case]
            if not any(spans) or spans != candidate:
                raise RuntimeError(
                    f"{case}: empty or mismatched spans in trial {trial}"
                )
            timings[case].append((baseline, tuned))
            totals[case] += sum(map(len, spans))
            print(
                f"{case} trial {trial}: {baseline:.3f} -> {tuned:.3f} ms/doc",
                flush=True,
            )
    for case, pairs in timings.items():
        baseline, tuned = map(median, zip(*pairs, strict=True))
        print(
            f"{case} median: {baseline:.3f} -> {tuned:.3f} ms/doc, "
            f"{baseline / tuned:.3f}x, {totals[case]} identical spans"
        )


def benchmark():
    print(platform.platform(), os.cpu_count(), "CPUs", flush=True)
    with TemporaryDirectory() as directory:
        install_models(directory)
        compare(directory)


def test_pii_ner_benchmark(capsys):
    import pytest

    event = os.getenv("GITHUB_EVENT_PATH")
    request = (
        json.loads(Path(event).read_text()).get("pull_request", {}) if event else {}
    )
    if "[ner-bench]" not in request.get("title", ""):
        pytest.skip("Opt-in benchmark downloads the CLI's pinned NER models")
    with capsys.disabled():
        benchmark()


if __name__ == "__main__":
    if len(sys.argv) == 1:
        benchmark()
    else:
        measure(sys.argv[1], int(sys.argv[2]))
