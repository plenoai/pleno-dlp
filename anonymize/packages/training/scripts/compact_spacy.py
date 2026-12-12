"""Compact a trusted HashEmbedCNN pipeline and compare reloaded NER predictions."""

import argparse
import json
import shutil
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

import numpy as np
import spacy
import srsly
from spacy.scorer import PRFScore

type Span = tuple[int, int, int, str]


def load_model(path: Path) -> spacy.Language:
    nlp = spacy.load(path)
    components = nlp.config["components"]
    encoder = components.get("tok2vec", {})
    decoder = components.get("ner", {})
    cnn = encoder.get("model", {})
    parser = decoder.get("model", {})
    listener = parser.get("tok2vec", {})
    tokenizers = {"ja": "spacy.ja.JapaneseTokenizer", "en": "spacy.Tokenizer.v1"}
    if not (
        nlp.component_names == nlp.pipe_names == ["tok2vec", "ner"]
        and nlp.lang in tokenizers
        and nlp.config["nlp"]["tokenizer"]["@tokenizers"] == tokenizers[nlp.lang]
        and encoder.get("factory") == "tok2vec"
        and cnn.get("@architectures") == "spacy.HashEmbedCNN.v2"
        and cnn.get("pretrained_vectors") is False
        and decoder.get("factory") == "ner"
        and parser.get("@architectures") == "spacy.TransitionBasedParser.v2"
        and parser.get("state_type") == "ner"
        and listener.get("@architectures") == "spacy.Tok2VecListener.v1"
    ):
        raise ValueError("Expected a standalone ja/en HashEmbedCNN.v2 → NER pipeline")
    vectors = nlp.vocab.vectors
    if (
        nlp.config["nlp"]["vectors"]["@vectors"] != "spacy.Vectors.v1"
        or vectors.mode != "default"
        or vectors.shape != (0, 0)
        or vectors.n_keys
        or nlp.vocab.lookups.tables
    ):
        raise ValueError("Refusing to compact a vocabulary with vectors or lookups")
    return nlp


def convert_weights(source: Path, target: Path, *, restore: bool) -> int:
    """Cast only Thinc parameter arrays; keep graph, attributes and moves intact."""
    before, after = ("<f2", "<f4") if restore else ("<f4", "<f2")
    old, new = ("model.fp16", "model") if restore else ("model", "model.fp16")
    shutil.copytree(source, target)
    total = 0
    for component in ("tok2vec", "ner"):
        original = target / component / old
        state = srsly.msgpack_loads(original.read_bytes())
        count = 0
        for layer in state["params"]:
            for key, weights in layer.items():
                if weights is None:
                    continue
                if weights.dtype != before or not np.isfinite(weights).all():
                    raise ValueError(f"Expected finite {before} weights in {component}")
                with np.errstate(over="raise"):
                    layer[key] = weights.astype(after)
                count += weights.size
        if not count or any(state["shims"]):
            raise ValueError(f"Unsupported Thinc model in {component}")
        with (target / component / new).open("xb") as stream:
            stream.write(srsly.msgpack_dumps(state))
        original.unlink()
        total += count
    return total


def sizes(path: Path) -> dict[str, int]:
    archive = BytesIO()
    size = 0
    with ZipFile(archive, "w", compression=ZIP_DEFLATED, compresslevel=9) as zipped:
        for file in sorted(path.rglob("*")):
            if file.is_file():
                data = file.read_bytes()
                size += len(data)
                zipped.writestr(file.relative_to(path).as_posix(), data)
    return {"bytes": size, "zip_bytes": archive.tell()}


def predict(nlp: spacy.Language, texts: list[str]) -> set[Span]:
    docs = nlp.pipe(texts, batch_size=32)
    return {
        (index, entity.start_char, entity.end_char, entity.label_)
        for index, doc in zip(range(len(texts)), docs, strict=True)
        for entity in doc.ents
    }


def compare(gold: set[Span], baseline: set[Span], predicted: set[Span]) -> dict:
    labels = sorted({span[-1] for span in gold | predicted | baseline})
    scores = {}
    for label in labels:
        score = PRFScore()
        score.score_set(
            {span for span in predicted if span[-1] == label},
            {span for span in gold if span[-1] == label},
        )
        scores[label] = score.to_dict()
    return {
        "predicted_spans": len(predicted),
        "changed_documents": len({span[0] for span in baseline ^ predicted}),
        "removed_spans": len(baseline - predicted),
        "added_spans": len(predicted - baseline),
        "per_label": scores,
    }


def build(source: Path, output: Path, benchmarks: list[Path]) -> dict:
    rows = [row for path in benchmarks for row in json.loads(path.read_text("utf-8"))]
    if not rows:
        raise ValueError("Expected non-empty benchmark data")
    texts = [row["text"] for row in rows]
    gold = {
        (index, entity["start"], entity["end"], entity["label"])
        for index, row in enumerate(rows)
        for entity in row["entities"]
    }
    original = load_model(source)
    fp32, packed, restored = output / "fp32", output / "packed", output / "restored"
    shutil.copytree(source, fp32)
    (fp32 / "vocab/strings.json").write_text("[]", encoding="utf-8")
    count = convert_weights(fp32, packed, restore=False)
    convert_weights(packed, restored, restore=True)
    baseline = predict(original, texts)
    report = {
        "documents": len(texts),
        "unique_texts": len(set(texts)),
        "gold_spans": len(gold),
        "parameters": count,
        "fp32_parameter_bytes": count * np.dtype("<f4").itemsize,
        "fp16_parameter_bytes": count * np.dtype("<f2").itemsize,
        "source": sizes(source) | compare(gold, baseline, baseline),
        "packed": sizes(packed),
    }
    for path in (fp32, restored):
        candidate = predict(load_model(path), texts)
        report[path.name] = sizes(path) | compare(gold, baseline, candidate)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("build", "restore"):
        command = commands.add_parser(name)
        command.add_argument("source", type=Path)
        command.add_argument("output", type=Path)
        if name == "build":
            command.add_argument("benchmarks", nargs="+", type=Path, metavar="raw.json")
    args = parser.parse_args(argv)
    source, output = args.source.resolve(), args.output
    if not source.is_dir() or any(path.is_symlink() for path in source.rglob("*")):
        parser.error("Expected a local model directory without symlinks")
    if (
        output.exists()
        or output.is_symlink()
        or output.resolve().is_relative_to(source)
    ):
        parser.error("Output must be a new directory outside the source")
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as temporary:
        target = Path(temporary) / "result"
        if args.command == "restore":
            convert_weights(source, target, restore=True)
            load_model(target)
            target.rename(output)
            return 0
        report = build(source, target, args.benchmarks)
        result = json.dumps(report, indent=2, allow_nan=False)
        (target / "report.json").write_text(result + "\n", encoding="utf-8")
        target.rename(output)
    print(result)
    return int(any(report[name]["changed_documents"] for name in ("fp32", "restored")))


if __name__ == "__main__":
    raise SystemExit(main())
