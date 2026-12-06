"""Subconscious inner-thought reservoir backed by SQLite."""

from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
from datetime import UTC, datetime
import json
import math
from pathlib import Path
import re
import sqlite3
from typing import Callable, Iterator

from rasen_fuukin.core.contracts import LOCKED_DOMAINS, WhisperThought

_DOMAIN_SET: frozenset[str] = frozenset(LOCKED_DOMAINS)
_WHITESPACE_RE = re.compile(r"\s+")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS whisper_thoughts (
    thought_id TEXT PRIMARY KEY,
    intent_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    summary TEXT NOT NULL,
    staged_payload_json TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    salience REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL DEFAULT '',
    surfaced_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_whisper_thoughts_status_domain
    ON whisper_thoughts (status, domain);
"""


def _char_bigrams(text: str) -> Counter[str]:
    normalized = _WHITESPACE_RE.sub(" ", text.strip().lower())
    if not normalized:
        return Counter()
    if len(normalized) < 2:
        return Counter({normalized: 1})
    return Counter(normalized[i : i + 2] for i in range(len(normalized) - 1))


def bigram_cosine_similarity(text_a: str, text_b: str) -> float:
    """Zero-dependency character bigram cosine similarity in [0.0, 1.0]."""
    if not isinstance(text_a, str) or not isinstance(text_b, str):
        raise TypeError("text_a and text_b must be strings")
    vec_a = _char_bigrams(text_a)
    vec_b = _char_bigrams(text_b)
    if not vec_a or not vec_b:
        return 0.0

    if len(vec_a) > len(vec_b):
        vec_a, vec_b = vec_b, vec_a

    dot = sum(count * vec_b[gram] for gram, count in vec_a.items() if gram in vec_b)
    if dot <= 0:
        return 0.0
    norm_a = math.sqrt(sum(count * count for count in vec_a.values()))
    norm_b = math.sqrt(sum(count * count for count in vec_b.values()))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return min(1.0, max(0.0, dot / (norm_a * norm_b)))


def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _clamp_similarity(raw_value: float) -> float:
    if isinstance(raw_value, bool) or not isinstance(raw_value, (int, float)):
        return 0.0
    score = float(raw_value)
    if not math.isfinite(score):
        return 0.0
    return min(1.0, max(0.0, score))


def _exec_ddl_statements(conn: sqlite3.Connection, script: str) -> None:
    """Execute DDL statements individually without triggering implicit COMMIT."""
    buf = ""
    for line in script.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("--"):
            continue
        buf = f"{buf}\n{line}" if buf else line
        if sqlite3.complete_statement(buf):
            conn.execute(buf)
            buf = ""
    if buf.strip():
        conn.execute(buf)


class ThoughtReservoir:
    """SQLite-backed whisper pool surfacing deferred thoughts by multiplicative salience."""

    def __init__(
        self,
        db_path: Path | str,
        similarity_fn: Callable[[str, str], float] | None = None,
        *,
        hub: "RasenSQLiteHub | None" = None,
    ) -> None:
        if similarity_fn is not None and not callable(similarity_fn):
            raise TypeError("similarity_fn must be None or callable")
        self._similarity_fn: Callable[[str, str], float] = (
            bigram_cosine_similarity if similarity_fn is None else similarity_fn
        )

        self._hub = hub
        self._memory_conn: sqlite3.Connection | None = None

        if self._hub is not None:
            self._is_memory = bool(getattr(self._hub, "is_memory", False))
            self._db_path = str(self._hub.db_path)
            with self._connection(write=True) as conn:
                _exec_ddl_statements(conn, _SCHEMA_SQL)
        else:
            raw_path = str(db_path)
            self._is_memory = raw_path == ":memory:"
            self._db_path = raw_path

            if not self._is_memory:
                path_obj = Path(db_path)
                path_obj.parent.mkdir(parents=True, exist_ok=True)
                self._db_path = str(path_obj)
            else:
                self._memory_conn = sqlite3.connect(":memory:")
                self._memory_conn.row_factory = sqlite3.Row

            with self._connection(write=True) as conn:
                conn.executescript(_SCHEMA_SQL)

    @contextmanager
    def _connection(self, *, write: bool = True) -> Iterator[sqlite3.Connection]:
        if self._hub is not None:
            if write:
                with self._hub.transaction() as conn:
                    yield conn
            else:
                with self._hub.locked() as conn:
                    yield conn
            return

        if self._is_memory:
            if self._memory_conn is None:
                raise RuntimeError("In-memory ThoughtReservoir connection is closed")
            with self._memory_conn:
                yield self._memory_conn
            return

        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def close(self) -> None:
        """Close the persistent connection when backed by an in-memory database."""
        if self._hub is not None:
            return
        if self._memory_conn is not None:
            self._memory_conn.close()
            self._memory_conn = None

    def deposit(self, thought: WhisperThought) -> WhisperThought:
        """Persist or update a WhisperThought in the whisper_thoughts table."""
        if not isinstance(thought, WhisperThought):
            raise TypeError("thought must be a WhisperThought instance")

        payload_json = json.dumps(thought.staged_payload, ensure_ascii=False, sort_keys=True)
        tags_json = json.dumps(list(thought.tags), ensure_ascii=False)
        with self._connection(write=True) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO whisper_thoughts (
                    thought_id,
                    intent_id,
                    domain,
                    summary,
                    staged_payload_json,
                    tags_json,
                    salience,
                    status,
                    created_at,
                    surfaced_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    thought.thought_id,
                    thought.intent_id,
                    thought.domain,
                    thought.summary,
                    payload_json,
                    tags_json,
                    thought.salience,
                    thought.status,
                    thought.created_at,
                    None if thought.status == "pending" else _utc_now_iso(),
                ),
            )
        return thought

    def surface_for_context(
        self,
        context_text: str,
        *,
        domain: str | None = None,
        top_k: int = 3,
        min_score: float = 0.12,
        consume: bool = True,
    ) -> list[tuple[WhisperThought, float]]:
        """Surface top-k pending thoughts ranked by similarity * salience."""
        if not isinstance(context_text, str):
            raise TypeError("context_text must be a string")
        if domain is not None:
            if not isinstance(domain, str) or domain not in _DOMAIN_SET:
                choices = ", ".join(LOCKED_DOMAINS)
                raise ValueError(f"Invalid domain {domain!r}; expected one of: {choices}")
        if isinstance(top_k, bool) or not isinstance(top_k, int):
            raise TypeError("top_k must be an integer")
        if isinstance(min_score, bool) or not isinstance(min_score, (int, float)) or not math.isfinite(float(min_score)):
            raise ValueError("min_score must be a finite number")

        if top_k <= 0 or not context_text.strip():
            return []

        threshold = float(min_score)
        with self._connection(write=bool(consume)) as conn:
            if domain is None:
                rows = conn.execute(
                    """
                    SELECT thought_id, intent_id, domain, summary, staged_payload_json,
                           tags_json, salience, status, created_at
                    FROM whisper_thoughts
                    WHERE status = 'pending'
                    """
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT thought_id, intent_id, domain, summary, staged_payload_json,
                           tags_json, salience, status, created_at
                    FROM whisper_thoughts
                    WHERE status = 'pending' AND domain = ?
                    """,
                    (domain,),
                ).fetchall()

            scored: list[tuple[WhisperThought, float]] = []
            for row in rows:
                thought = self._row_to_thought(row)
                candidate_text = self._build_candidate_text(thought)
                similarity = _clamp_similarity(
                    self._similarity_fn(context_text, candidate_text)
                )
                score = similarity * thought.salience
                if score >= threshold:
                    scored.append((thought, score))

            scored.sort(
                key=lambda item: (
                    -item[1],
                    -item[0].salience,
                    item[0].created_at,
                    item[0].thought_id,
                )
            )
            selected = scored[:top_k]

            if consume and selected:
                surfaced_at = _utc_now_iso()
                conn.executemany(
                    """
                    UPDATE whisper_thoughts
                    SET status = 'surfaced', surfaced_at = ?
                    WHERE thought_id = ?
                    """,
                    [(surfaced_at, thought.thought_id) for thought, _ in selected],
                )
                selected = [
                    (
                        WhisperThought(
                            thought_id=thought.thought_id,
                            intent_id=thought.intent_id,
                            domain=thought.domain,
                            summary=thought.summary,
                            staged_payload=thought.staged_payload,
                            tags=thought.tags,
                            salience=thought.salience,
                            status="surfaced",
                            created_at=thought.created_at,
                        ),
                        score,
                    )
                    for thought, score in selected
                ]

        return selected

    def get(self, thought_id: str) -> WhisperThought | None:
        """Fetch a single WhisperThought by ID."""
        with self._connection(write=False) as conn:
            row = conn.execute(
                """
                SELECT thought_id, intent_id, domain, summary, staged_payload_json,
                       tags_json, salience, status, created_at
                FROM whisper_thoughts
                WHERE thought_id = ?
                """,
                (thought_id,),
            ).fetchone()
        return None if row is None else self._row_to_thought(row)

    def resolve_thought(
        self,
        thought_id: str,
        *,
        status: str = "surfaced",
        now_iso: str | None = None,
    ) -> WhisperThought | None:
        """Resolve one pending thought and return its updated row."""
        if status not in ("surfaced", "dismissed"):
            raise ValueError("status must be 'surfaced' or 'dismissed'")
        ts = _utc_now_iso() if now_iso is None else now_iso
        with self._connection(write=True) as conn:
            row = conn.execute(
                """
                UPDATE whisper_thoughts
                SET status = ?, surfaced_at = ?
                WHERE thought_id = ? AND status = 'pending'
                RETURNING thought_id, intent_id, domain, summary, staged_payload_json,
                          tags_json, salience, status, created_at
                """,
                (status, ts, thought_id),
            ).fetchone()
            return None if row is None else self._row_to_thought(row)

    def list_thoughts(
        self,
        *,
        status: str | None = None,
        domain: str | None = None,
    ) -> list[WhisperThought]:
        """List stored thoughts optionally filtered by status and/or domain."""
        clauses: list[str] = []
        params: list[str] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if domain is not None:
            if domain not in _DOMAIN_SET:
                choices = ", ".join(LOCKED_DOMAINS)
                raise ValueError(f"Invalid domain {domain!r}; expected one of: {choices}")
            clauses.append("domain = ?")
            params.append(domain)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connection(write=False) as conn:
            rows = conn.execute(
                f"""
                SELECT thought_id, intent_id, domain, summary, staged_payload_json,
                       tags_json, salience, status, created_at
                FROM whisper_thoughts
                {where_sql}
                ORDER BY created_at ASC, thought_id ASC
                """,
                params,
            ).fetchall()
        return [self._row_to_thought(row) for row in rows]

    @staticmethod
    def _build_candidate_text(thought: WhisperThought) -> str:
        if not thought.tags:
            return thought.summary
        return f"{thought.summary} {' '.join(thought.tags)}"

    @staticmethod
    def _row_to_thought(row: sqlite3.Row) -> WhisperThought:
        return WhisperThought(
            thought_id=row["thought_id"],
            intent_id=row["intent_id"],
            domain=row["domain"],
            summary=row["summary"],
            staged_payload=json.loads(row["staged_payload_json"]),
            tags=tuple(json.loads(row["tags_json"])),
            salience=float(row["salience"]),
            status=row["status"],
            created_at=row["created_at"],
        )


__all__ = ["ThoughtReservoir", "bigram_cosine_similarity"]
