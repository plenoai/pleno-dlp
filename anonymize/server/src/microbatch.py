"""Bounded, opt-in micro-batching of the default engine's NLP step.

Concurrent requests share one spaCy ``nlp.pipe`` call. Every other step
(recognizers, entity filter, context enhancement, thresholds) still runs per
request through ``AnalyzerEngine.analyze``.

There is no batching window: a request that finds the worker idle runs at once,
and a batch forms only from requests that arrived while the previous batch was
running. All queue state belongs to the event loop; the single worker thread
only computes.
"""

import asyncio
import json
import logging
import os
from collections import deque
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger("pleno-anonymize")

_ENV_PREFIX = "ANALYZE_BATCH_"


class BatchUnavailable(Exception):
    """The request was refused: too many pending requests, or shutting down."""


class BatchDeadlineExceeded(Exception):
    """The request did not finish within the deadline."""


@dataclass(frozen=True)
class BatchConfig:
    max_docs: int = 8
    max_bytes: int = 16_384
    # Longer documents gain almost nothing from batching and would delay the
    # short ones that share their batch, so they keep the unbatched path.
    max_doc_bytes: int = 4_096
    max_pending: int = 64
    deadline_ms: int = 10_000

    def __post_init__(self) -> None:
        for name, value in vars(self).items():
            if value < 1:
                raise ValueError(f"{name} must be at least 1")
        if self.max_doc_bytes > self.max_bytes:
            raise ValueError("max_doc_bytes must not exceed max_bytes")

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> "BatchConfig | None":
        """Return None unless ANALYZE_BATCH_ENABLED is 1."""
        enabled = env.get(f"{_ENV_PREFIX}ENABLED", "0")
        if enabled not in ("0", "1"):
            raise ValueError(f"{_ENV_PREFIX}ENABLED must be 0 or 1")
        if enabled == "0":
            return None
        return cls(
            **{
                name: int(env[key])
                for name in cls.__dataclass_fields__
                if (key := _ENV_PREFIX + name.upper()) in env
            }
        )


def _byte_len(text: str) -> int:
    # JSON strings may hold lone surrogates, which strict UTF-8 rejects.
    return len(text.encode("utf-8", "surrogatepass"))


@dataclass(eq=False)
class _Item:
    # repr=False keeps request text out of logs and tracebacks.
    text: str = field(repr=False)
    language: str
    entities: tuple[str, ...] | None
    size: int
    future: asyncio.Future = field(repr=False)


class MicroBatcher:
    """Create and use on one event loop."""

    def __init__(self, get_analyzer: Callable[[], Any], config: BatchConfig) -> None:
        self._get_analyzer = get_analyzer
        self._config = config
        self._queue: deque[_Item] = deque()
        self._running: list[_Item] = []
        self._task: asyncio.Task | None = None
        self._closed = False
        self._executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="analyze-batch"
        )

    def accepts(self, text: str) -> bool:
        """Whether the text is small enough to share a batch."""
        # A character is at least one byte, so skip encoding obvious misses.
        limit = self._config.max_doc_bytes
        return len(text) <= limit and _byte_len(text) <= limit

    async def analyze(
        self, text: str, language: str, entities: tuple[str, ...] | None = None
    ) -> list:
        """Return what ``AnalyzerEngine.analyze`` returns for this text."""
        if self._closed:
            raise BatchUnavailable("shutting down")
        if len(self._queue) + len(self._running) >= self._config.max_pending:
            raise BatchUnavailable("too many pending requests")

        item = _Item(
            text,
            language,
            entities,
            _byte_len(text),
            asyncio.get_running_loop().create_future(),
        )
        self._queue.append(item)
        if self._task is None:
            self._task = asyncio.create_task(self._drain())
        try:
            async with asyncio.timeout(self._config.deadline_ms / 1000) as deadline:
                return await item.future
        except TimeoutError:
            if deadline.expired():
                raise BatchDeadlineExceeded from None
            raise
        finally:
            # On a deadline or a cancelled caller, drop the text now if it is
            # still queued. A running item is skipped by the worker instead.
            if item in self._queue:
                self._queue.remove(item)

    async def aclose(self) -> None:
        """Refuse queued and new requests, then wait for the running batch."""
        self._closed = True
        while self._queue:
            item = self._queue.popleft()
            if not item.future.done():
                item.future.set_exception(BatchUnavailable("shutting down"))
        if self._task is not None:
            await self._task
        self._executor.shutdown(wait=False)

    def _next_batch(self) -> list[_Item]:
        """Take the oldest request plus queued ones it can share a batch with."""
        batch: list[_Item] = []
        size = 0
        for item in list(self._queue):
            if len(batch) == self._config.max_docs:
                break
            if batch and (
                item.language != batch[0].language
                or size + item.size > self._config.max_bytes
            ):
                continue
            self._queue.remove(item)
            batch.append(item)
            size += item.size
        return batch

    async def _drain(self) -> None:
        loop = asyncio.get_running_loop()
        try:
            while self._queue:
                self._running = self._next_batch()
                try:
                    outcomes = await loop.run_in_executor(
                        self._executor, self._run, self._running
                    )
                except Exception as e:  # noqa: BLE001 - delivered to every caller
                    outcomes = [e] * len(self._running)
                for item, outcome in zip(self._running, outcomes, strict=True):
                    if item.future.done():
                        continue
                    if isinstance(outcome, Exception):
                        item.future.set_exception(outcome)
                    else:
                        item.future.set_result(outcome)
                self._running = []
                # Do not keep the last batch's text while idle.
                item = outcome = outcomes = None
        finally:
            self._running = []
            self._task = None

    def _run(self, batch: list[_Item]) -> list:
        """Worker thread: one result list or exception per item, in order."""
        analyzer = self._get_analyzer()
        artifacts = self._batch_artifacts(analyzer, batch)
        outcomes: list = []
        for item, nlp_artifacts in zip(batch, artifacts, strict=True):
            if item.future.done():
                outcomes.append(None)
                continue
            try:
                # Without artifacts Presidio runs the model on this text alone,
                # so one bad document fails only its own request.
                outcomes.append(
                    analyzer.analyze(
                        text=item.text,
                        language=item.language,
                        entities=list(item.entities) if item.entities else None,
                        nlp_artifacts=nlp_artifacts,
                    )
                )
            except Exception as e:  # noqa: BLE001 - re-raised in the caller
                outcomes.append(e)
        return outcomes

    def _batch_artifacts(self, analyzer: Any, batch: list[_Item]) -> list:
        if len(batch) == 1:
            return [None]
        texts = [item.text for item in batch]
        try:
            pairs = list(
                analyzer.nlp_engine.process_batch(
                    texts, language=batch[0].language, batch_size=len(batch)
                )
            )
            # Offsets are only valid for the exact text they were computed on.
            if [text for text, _ in pairs] != texts:
                raise ValueError("batch output does not match its input")
            return [artifacts for _, artifacts in pairs]
        except Exception as e:  # noqa: BLE001 - retried one document at a time
            # The message may quote the input, so log only the type.
            logger.warning(
                json.dumps(
                    {
                        "event": "analyze_batch_fallback",
                        "docs": len(batch),
                        "error_type": type(e).__name__,
                    }
                )
            )
            return [None] * len(batch)
