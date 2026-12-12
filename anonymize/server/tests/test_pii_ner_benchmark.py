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
from itertools import permutations
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[3]
CASES = {"short": (128, 1), "long": (16, 32)}
LANGUAGES = ("ja", "en")
MODES = ("default", "one", "pipe8")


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


def infer(pipeline, texts, mode):
    if mode == "pipe8":
        return list(pipeline.pipe(texts, batch_size=8))
    return [pipeline(text) for text in texts]


def measure(directory, trial, mode):
    sys.path.insert(0, directory)
    import spacy
    from threadpoolctl import threadpool_info

    results = {}
    for lang in LANGUAGES:
        pipeline = spacy.load(f"pleno_anonymize_{lang}")
        for length, (count, lines) in CASES.items():
            base = (trial + 1) * 10000 + lines * 1000
            warmup = [sample(lang, index * lines, lines) for index in range(8)]
            texts = [
                sample(lang, base + index * lines, lines) for index in range(count)
            ]
            infer(pipeline, warmup, mode)
            start = perf_counter_ns()
            documents = infer(pipeline, texts, mode)
            elapsed = perf_counter_ns() - start
            spans = [
                [(ent.start_char, ent.end_char, ent.label_) for ent in doc.ents]
                for doc in documents
            ]
            del documents
            results[f"{lang}/{length}"] = (elapsed / count / 1e6, spans)
    pools = [(pool["internal_api"], pool["num_threads"]) for pool in threadpool_info()]
    print(f"spaCy {spacy.__version__} {mode}: {pools}", file=sys.stderr)
    print(json.dumps(results))


def compare(directory):
    timings = defaultdict(list)
    totals = defaultdict(int)
    env = os.environ.copy()
    for variable in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "GOTO_NUM_THREADS"):
        env.pop(variable, None)
    for trial, order in enumerate(permutations(MODES)):
        samples = {}
        for mode in order:
            worker = env | {"OPENBLAS_NUM_THREADS": "1"} if mode == "one" else env
            output = subprocess.check_output(
                [sys.executable, __file__, directory, str(trial), mode], env=worker
            )
            samples[mode] = json.loads(output)
        for case, (_, spans) in samples["default"].items():
            if not any(spans):
                raise RuntimeError(f"{case}: no detections in trial {trial}")
            for mode in MODES:
                elapsed, candidate = samples[mode][case]
                if spans != candidate:
                    raise RuntimeError(f"{case} trial {trial}: {mode} span mismatch")
                timings[case, mode].append(elapsed)
            totals[case] += sum(map(len, spans))
            values = [f"{mode}={samples[mode][case][0]:.3f}" for mode in MODES]
            print(f"{case} trial {trial}: {' '.join(values)} ms/doc", flush=True)
    for case, total in totals.items():
        baseline, one, batch = (median(timings[case, mode]) for mode in MODES)
        print(
            f"{case} median ms/doc: default={baseline:.3f}, "
            f"one={one:.3f} ({baseline / one:.3f}x), "
            f"pipe8={batch:.3f} ({baseline / batch:.3f}x), {total} identical spans"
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
        measure(sys.argv[1], int(sys.argv[2]), sys.argv[3])
