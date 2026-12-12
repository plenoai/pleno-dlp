"""Build a shared Sudachi corpus from the project's synthetic generators only."""

import argparse
import hashlib
import json
import random
import re
import unicodedata
from collections import Counter
from pathlib import Path

import spacy
from spacy.tokens import Doc

from pleno_ner_training import augment_en_data, augment_ja_data
from pleno_ner_training.convert_to_docbin import save_docbin
from pleno_ner_training.evaluate import ACCEPTANCE_CRITERIA

ROOT = Path("output/bilingual")
SLICES = ("ja", "en", "mixed")
SPLITS = ("train", "dev", "test")
US_ADDRESS = re.compile(r"(\d+) ([^,]+), (?:([^,]+), )?([^,]+), ([A-Z]{2}) (\d{5})")


def normalize(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def partition(row: dict) -> str:
    """Hash the original template, not the sampled names or component counts."""
    text = row["text"]
    template = text
    boundary = len(text)
    for entity in reversed(row["entities"]):
        start, end = entity["start"], entity["end"]
        if not 0 <= start < end <= boundary or text[start:end] != entity.get(
            "text", text[start:end]
        ):
            raise ValueError("invalid, overlapping or unordered annotation")
        template = template[:start] + "#" + template[end:]
        boundary = start
    digest = hashlib.sha256(f"42:{normalize(template)}".encode()).digest()
    return {1: "test", 5: "dev"}.get(int.from_bytes(digest) % 10, "train")


def english_components(row: dict) -> dict:
    """Only the older augmentation templates use full English names/addresses."""
    entities = []
    for entity in row["entities"]:
        label = entity["label"]
        value = entity["text"]
        if label == "PERSON":
            spans = [part.span() for part in re.finditer(r"\S+", value)]
        elif label == "ADDRESS":
            match = US_ADDRESS.fullmatch(value)
            if not match:
                raise ValueError("unexpected synthetic address template")
            spans = [match.span(index) for index in range(1, 7) if match[index]]
        else:
            entities.append(entity)
            continue
        for start, end in spans:
            entities.append(
                {
                    "start": entity["start"] + start,
                    "end": entity["start"] + end,
                    "label": label,
                    "text": value[start:end],
                }
            )
    return {"text": row["text"], "entities": entities}


def sources(count: int, faker_count: int, seed: int):
    random.seed(seed)
    yield "ja", augment_ja_data.generate_augmented_docs(count, count // 10), False
    random.seed(seed)
    yield "en", augment_en_data.generate_augmented_docs(count), True
    if faker_count:
        from pleno_ner_training import generate_faker_en, generate_faker_ja

        yield "ja", generate_faker_ja.generate_docs(faker_count, seed), False
        yield "en", generate_faker_en.generate_docs(faker_count, seed), False


def mix(first: dict, second: dict) -> dict:
    prefix = first["text"] + "\n"
    shifted = [
        {
            **entity,
            "start": entity["start"] + len(prefix),
            "end": entity["end"] + len(prefix),
        }
        for entity in second["entities"]
    ]
    return {"text": prefix + second["text"], "entities": first["entities"] + shifted}


def split_sources(corpora, seed: int) -> tuple[dict, Counter]:
    splits = {split: {name: [] for name in SLICES} for split in SPLITS}
    seen = set()
    duplicates = Counter()
    for language, rows, full_english in corpora:
        for row in rows:
            key = normalize(row["text"])
            if key in seen:
                duplicates[language] += 1
                continue
            seen.add(key)
            split = partition(row)
            splits[split][language].append(
                english_components(row) if full_english else row
            )

    rng = random.Random(seed)
    for split, slices in splits.items():
        rng.shuffle(slices["ja"])
        rng.shuffle(slices["en"])
        pairs = zip(slices["ja"], slices["en"], strict=False)
        stride = 4 if split == "train" else 1
        for index, (ja, en) in enumerate(pairs):
            if index % stride:
                continue
            row = mix(ja, en) if (index // stride) % 2 == 0 else mix(en, ja)
            key = normalize(row["text"])
            if key in seen:
                duplicates["mixed"] += 1
                continue
            seen.add(key)
            slices["mixed"].append(row)
    return splits, duplicates


def align(nlp: spacy.Language, row: dict) -> tuple[Doc | None, int]:
    doc = nlp.make_doc(row["text"])
    spans = [
        doc.char_span(
            entity["start"],
            entity["end"],
            label=entity["label"],
            alignment_mode="strict",
        )
        for entity in row["entities"]
    ]
    failures = spans.count(None)
    if failures:
        return None, failures
    doc.ents = spans
    return doc, 0


def prepare(output: Path, count: int, faker_count: int, seed: int) -> dict:
    if count <= 0 or faker_count < 0:
        raise ValueError("count must be positive and faker_count non-negative")
    splits, duplicates = split_sources(sources(count, faker_count, seed), seed)
    nlp = spacy.blank("ja")
    report = {
        "source": "pleno-synthetic-bilingual-v1",
        "seed": seed,
        "count": count,
        "faker_count": faker_count,
        "duplicates": duplicates,
        "sha256": {},
    }
    rng = random.Random(seed)
    for split, slices in splits.items():
        report[split] = {}
        docs = []
        for name, rows in slices.items():
            labels = Counter()
            failures = unaligned = total_spans = 0
            for row in rows:
                doc, misses = align(nlp, row)
                total_spans += len(row["entities"])
                failures += misses
                unaligned += int(doc is None)
                if split != "test":
                    if doc is None:
                        continue
                    docs.append(doc)
                labels.update(entity["label"] for entity in row["entities"])
            excluded = unaligned if split != "test" else 0
            report[split][name] = {
                "documents": len(rows),
                "spans": total_spans,
                "misaligned_spans": failures,
                "unaligned_docs": unaligned,
                "excluded_docs": excluded,
                "kept_docs": len(rows) - excluded,
                "kept_labels": labels,
            }
            missing = ACCEPTANCE_CRITERIA[name].keys() - labels.keys()
            if missing:
                raise ValueError(
                    f"{split}/{name}: missing labels {sorted(missing)}; increase --count"
                )
        if split == "test":
            (output / "test.json").write_text(
                json.dumps(slices, ensure_ascii=False), encoding="utf-8"
            )
        else:
            rng.shuffle(docs)
            target = output / "fit" / f"{split}.spacy"
            save_docbin(docs, target)
            report["sha256"][target.name] = hashlib.sha256(
                target.read_bytes()
            ).hexdigest()
    (output / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "corpus")
    parser.add_argument(
        "--count", type=int, default=5000, help="augmentation budget per language"
    )
    parser.add_argument(
        "--faker-count", type=int, default=0, help="optional Faker rows per language"
    )
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    print(
        json.dumps(
            prepare(args.output_dir, args.count, args.faker_count, args.seed), indent=2
        )
    )


if __name__ == "__main__":
    main()
