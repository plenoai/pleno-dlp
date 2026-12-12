"""Gate one RunPod artifact on JA, EN and mixed held-out character spans."""

import argparse
import json
from collections import defaultdict
from pathlib import Path
from time import perf_counter

import spacy
from spacy.scorer import PRFScore

from pleno_ner_training.evaluate import print_report
from pleno_ner_training.prepare_bilingual import ROOT, SLICES


def score_slice(nlp: spacy.Language, rows: list[dict]) -> dict:
    if not rows:
        raise ValueError("empty bilingual evaluation slice")
    overall = PRFScore()
    per_type = defaultdict(PRFScore)
    elapsed = 0.0
    for row in rows:
        start = perf_counter()
        prediction = nlp(row["text"])
        elapsed += perf_counter() - start
        predicted = {
            (span.start_char, span.end_char, span.label_) for span in prediction.ents
        }
        gold = {(item["start"], item["end"], item["label"]) for item in row["entities"]}
        overall.score_set(predicted, gold)
        for label in {span[2] for span in predicted | gold}:
            per_type[label].score_set(
                {span for span in predicted if span[2] == label},
                {span for span in gold if span[2] == label},
            )
    return {
        "num_docs": len(rows),
        "latency_ms_per_doc": round(elapsed * 1000 / len(rows), 3),
        "ents_p": overall.precision,
        "ents_r": overall.recall,
        "ents_f": overall.fscore,
        "ents_per_type": {
            label: {**score.to_dict(), "support": score.tp + score.fn}
            for label, score in sorted(per_type.items())
        },
    }


def evaluate(nlp: spacy.Language, slices: dict) -> dict:
    results = {}
    for name in SLICES:
        scores = score_slice(nlp, slices[name])
        scores["passed"] = print_report(scores, name)
        results[name] = scores
    return {
        "slices": results,
        "passed": all(scores["passed"] for scores in results.values()),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, default=ROOT / "model-best")
    parser.add_argument("--test-data", type=Path, default=ROOT / "corpus/test.json")
    parser.add_argument("--output-json", type=Path, default=ROOT / "scores.json")
    args = parser.parse_args()
    slices = json.loads(args.test_data.read_text(encoding="utf-8"))
    report = evaluate(spacy.load(args.model), slices)
    report["model_bytes"] = sum(
        item.stat().st_size for item in args.model.rglob("*") if item.is_file()
    )
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    raise SystemExit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()
