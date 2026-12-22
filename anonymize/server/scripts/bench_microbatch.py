"""Compare /api/analyze with and without micro-batching, over real HTTP.

Starts one uvicorn process per mode and round, sends unique synthetic
documents from a closed loop, and fails if any response differs between modes.
Needs the pleno_anonymize_* wheel of each benchmarked language.

    uv run --no-sync python scripts/bench_microbatch.py --languages ja en
"""

import argparse
import asyncio
import json
import os
import random
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path

import httpx

SERVER_DIR = Path(__file__).resolve().parents[1]
MODES = ("unbatched", "batched")

JA = (
    "担当は{ja}です。電話番号は090-{a:04d}-{b:04d}です。",
    "株式会社サンプル{a}の{ja}は東京都千代田区丸の内{c}丁目に住んでいます。",
    "メールはuser{a}@example.comまで。受付番号は{b}です。",
    "会議は{c}時に始まり、議題{a}を確認しました。",
)
EN = (
    "Please contact {en} at user{a}@example.com about ticket {b}.",
    "{en} moved to {a} Main Street and called 212-555-{b:04d}.",
    "The meeting starts at {c} and covers item {a}.",
)
JA_NAMES = ("山田太郎", "佐藤花子", "鈴木一郎", "高橋美咲", "田中健")
EN_NAMES = ("John Smith", "Mary Johnson", "Robert Brown", "Linda Davis")
SENTENCES = {"short": (1, 3), "long": (100, 140)}


def document(rng: random.Random, language: str, length: str) -> dict:
    templates = {"ja": JA, "en": EN}[language]
    parts = [
        rng.choice(templates).format(
            ja=rng.choice(JA_NAMES),
            en=rng.choice(EN_NAMES),
            a=rng.randrange(10_000),
            b=rng.randrange(10_000),
            c=rng.randrange(1, 13),
        )
        for _ in range(rng.randint(*SENTENCES[length]))
    ]
    if rng.random() < 0.1:
        # Mixed-language text.
        parts.append(
            rng.choice(EN if language == "ja" else JA).format(
                ja=rng.choice(JA_NAMES), en=rng.choice(EN_NAMES), a=1, b=2, c=3
            )
        )
    body = {"text": f"{rng.getrandbits(48):x} " + " ".join(parts), "language": language}
    if rng.random() < 0.1:
        body["entities"] = ["PERSON"]
    return body


def workload(name: str, count: int, languages: list[str], seed: int) -> list[dict]:
    rng = random.Random(f"{name}:{seed}")
    # "mixed" is 1 long document in 20.
    return [
        document(
            rng,
            languages[i % len(languages)],
            ("long" if rng.random() < 0.05 else "short") if name == "mixed" else name,
        )
        for i in range(count)
    ]


def start_server(mode: str, cpus: int) -> tuple[subprocess.Popen, str]:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = os.environ | {
        "ANALYZE_BATCH_ENABLED": "1" if mode == "batched" else "0",
        # Only the default engine is measured; do not download the others.
        "HF_HUB_OFFLINE": "1",
    }
    allowed = set(sorted(os.sched_getaffinity(0))[:cpus])
    process = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "src.app:app", "--port", str(port)],
        cwd=SERVER_DIR,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        preexec_fn=lambda: os.sched_setaffinity(0, allowed),
    )
    return process, f"http://127.0.0.1:{port}"


def peak_rss_mb(pid: int) -> float:
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmHWM:"):
            return int(line.split()[1]) / 1024
    raise RuntimeError("VmHWM not found")


async def run_load(client, docs: list[dict], concurrency: int):
    pending = iter(enumerate(docs))
    latencies: list[float] = []
    outputs: list = [None] * len(docs)

    async def worker():
        for i, doc in pending:
            begin = time.perf_counter()
            response = await client.post("/api/analyze", json=doc)
            latencies.append((time.perf_counter() - begin) * 1000)
            outputs[i] = (response.status_code, response.text)

    begin = time.perf_counter()
    await asyncio.gather(*(worker() for _ in range(concurrency)))
    return len(docs) / (time.perf_counter() - begin), latencies, outputs


async def run_mode(mode: str, args, seed: int) -> dict:
    process, url = start_server(mode, args.cpus)
    try:
        limits = httpx.Limits(max_connections=max(args.concurrency))
        async with httpx.AsyncClient(
            base_url=url, timeout=120, limits=limits
        ) as client:
            for _ in range(600):
                try:
                    if (await client.get("/ready")).status_code == 200:
                        break
                except httpx.TransportError:
                    pass
                if process.poll() is not None:
                    raise RuntimeError("server exited during startup")
                await asyncio.sleep(0.2)
            else:
                raise RuntimeError("server did not become ready")
            await run_load(client, workload("short", 40, args.languages, -1), 4)
            cells = {}
            for name in ("short", "long", "mixed"):
                count = args.docs // 5 if name == "long" else args.docs
                for concurrency in args.concurrency:
                    docs = workload(
                        name, count, args.languages, seed * 1000 + concurrency
                    )
                    cells[name, concurrency] = await run_load(client, docs, concurrency)
            return {"cells": cells, "rss": peak_rss_mb(process.pid)}
    finally:
        process.terminate()
        process.wait()


def percentile(values: list[float], q: int) -> float:
    return statistics.quantiles(values, n=100, method="inclusive")[q - 1]


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--languages", nargs="+", choices=["ja", "en"], default=["ja", "en"]
    )
    parser.add_argument("--concurrency", nargs="+", type=int, default=[1, 8, 32])
    parser.add_argument("--docs", type=int, default=400)
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--cpus", type=int, default=1, help="CPUs given to the server")
    args = parser.parse_args()

    runs: dict[str, list[dict]] = {mode: [] for mode in MODES}
    for r in range(args.rounds):
        for mode in MODES if r % 2 == 0 else reversed(MODES):
            runs[mode].append(await run_mode(mode, args, r))

    compared = differing = failed = 0
    for old, new in zip(runs["unbatched"], runs["batched"], strict=True):
        for cell in old["cells"]:
            pairs = zip(old["cells"][cell][2], new["cells"][cell][2], strict=True)
            for a, b in pairs:
                compared += 1
                differing += a != b
                failed += a[0] != 200 or b[0] != 200

    print(f"cpus={args.cpus} languages={args.languages} rounds={args.rounds}")
    print("| load | clients | mode | docs/s | p50 ms | p95 ms |")
    print("|---|---|---|---|---|---|")
    for name, concurrency in runs["unbatched"][0]["cells"]:
        for mode in MODES:
            cells = [run["cells"][name, concurrency] for run in runs[mode]]
            latencies = [ms for cell in cells for ms in cell[1]]
            print(
                f"| {name} | {concurrency} | {mode} "
                f"| {statistics.median(cell[0] for cell in cells):.1f} "
                f"| {percentile(latencies, 50):.1f} | {percentile(latencies, 95):.1f} |"
            )
    for mode in MODES:
        print(f"peak RSS {mode}: {max(run['rss'] for run in runs[mode]):.0f} MB")
    print(json.dumps({"compared": compared, "differing": differing, "failed": failed}))
    return 1 if differing or failed else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
