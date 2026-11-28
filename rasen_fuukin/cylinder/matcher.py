"""Zero-dependency CJK-Bigram sparse matcher and float32 vector cosine utilities."""

from __future__ import annotations

from collections import Counter
import math
import re
import struct
from typing import Sequence
import unicodedata

_KANA_VOICE_MARKS: frozenset[str] = frozenset(("\u3099", "\u309a"))
_CJK_RANGES: tuple[tuple[int, int], ...] = (
    (0x3400, 0x4DBF),
    (0x4E00, 0x9FFF),
    (0xF900, 0xFAFF),
    (0x20000, 0x2EBEF),
)
_KANA_RANGES: tuple[tuple[int, int], ...] = (
    (0x3041, 0x3096),
    (0x309D, 0x309F),
    (0x30A1, 0x30FA),
    (0x30FC, 0x30FF),
    (0x31F0, 0x31FF),
)


def _in_ranges(codepoint: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    for low, high in ranges:
        if low <= codepoint <= high:
            return True
    return False


def _fold_accents(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    filtered = "".join(
        ch
        for ch in decomposed
        if unicodedata.category(ch) != "Mn" or ch in _KANA_VOICE_MARKS
    )
    return unicodedata.normalize("NFC", filtered)


def _char_bucket(ch: str) -> str:
    cp = ord(ch)
    if _in_ranges(cp, _CJK_RANGES):
        return "cjk"
    if _in_ranges(cp, _KANA_RANGES):
        return "kana"
    if ch.isalnum():
        return "word"
    return "sep"


def _emit_segment(tokens: list[str], kind: str, buf: list[str]) -> None:
    if not buf:
        return
    segment = "".join(buf)
    if kind in ("cjk", "kana"):
        if len(segment) == 1:
            tokens.append(segment)
        else:
            for idx in range(len(segment) - 1):
                tokens.append(segment[idx : idx + 2])
    elif kind == "word":
        tokens.append(segment.lower())
    buf.clear()


def tokenize_mixed(text: str) -> list[str]:
    """Tokenize mixed Unicode text with NFKD accent folding, CJK/Kana bigrams, and lowercase Unicode words."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if not text or not text.strip():
        return []

    folded = _fold_accents(text)
    tokens: list[str] = []
    cur_kind = "sep"
    buf: list[str] = []

    for ch in folded:
        kind = _char_bucket(ch)
        if kind == "sep":
            _emit_segment(tokens, cur_kind, buf)
            cur_kind = "sep"
            continue
        if kind != cur_kind:
            _emit_segment(tokens, cur_kind, buf)
            cur_kind = kind
        buf.append(ch)

    _emit_segment(tokens, cur_kind, buf)
    return tokens


def sparse_similarity(query: str, document: str) -> float:
    """Compute normalized TF cosine similarity in [0.0, 1.0] over mixed CJK/Latin tokens."""
    query_tokens = tokenize_mixed(query)
    doc_tokens = tokenize_mixed(document)
    if not query_tokens or not doc_tokens:
        return 0.0

    q_tf = Counter(query_tokens)
    d_tf = Counter(doc_tokens)

    smaller, larger = (q_tf, d_tf) if len(q_tf) <= len(d_tf) else (d_tf, q_tf)
    dot = math.fsum(count * larger[token] for token, count in smaller.items() if token in larger)
    if dot <= 0.0:
        return 0.0

    norm_q = math.sqrt(math.fsum(count * count for count in q_tf.values()))
    norm_d = math.sqrt(math.fsum(count * count for count in d_tf.values()))
    denom = norm_q * norm_d
    if denom <= 0.0:
        return 0.0

    score = dot / denom
    if score < 0.0:
        return 0.0
    if score > 1.0:
        return 1.0
    return score


def pack_f32_vector(vec: Sequence[float]) -> bytes:
    """Pack a finite numeric sequence into little-endian float32 bytes."""
    if isinstance(vec, (str, bytes, bytearray)):
        raise TypeError("vec must be a sequence of finite numbers")
    values: list[float] = []
    for item in vec:
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise TypeError("All vector elements must be finite numbers")
        val = float(item)
        if not math.isfinite(val):
            raise ValueError("All vector elements must be finite")
        values.append(val)
    if not values:
        return b""
    return struct.pack(f"<{len(values)}f", *values)


def unpack_f32_cosine(blob_a: bytes, blob_b: bytes) -> float:
    """Compute zero-numpy cosine similarity between two little-endian float32 BLOB vectors."""
    if not isinstance(blob_a, (bytes, bytearray, memoryview)) or not isinstance(
        blob_b, (bytes, bytearray, memoryview)
    ):
        raise TypeError("blob_a and blob_b must be bytes-like objects")

    raw_a = bytes(blob_a)
    raw_b = bytes(blob_b)
    if not raw_a or not raw_b:
        return 0.0
    if len(raw_a) % 4 != 0 or len(raw_b) % 4 != 0:
        raise ValueError("float32 vector BLOB byte length must be a multiple of 4")
    if len(raw_a) != len(raw_b):
        raise ValueError(
            f"Vector dimension mismatch: {len(raw_a) // 4} vs {len(raw_b) // 4}"
        )

    dim = len(raw_a) // 4
    fmt = f"<{dim}f"
    vec_a = struct.unpack(fmt, raw_a)
    vec_b = struct.unpack(fmt, raw_b)

    dot = math.fsum(a * b for a, b in zip(vec_a, vec_b))
    norm_a = math.sqrt(math.fsum(a * a for a in vec_a))
    norm_b = math.sqrt(math.fsum(b * b for b in vec_b))
    denom = norm_a * norm_b
    if denom <= 0.0 or not math.isfinite(dot) or not math.isfinite(denom):
        return 0.0

    cosine = dot / denom
    if cosine > 1.0:
        return 1.0
    if cosine < -1.0:
        return -1.0
    return cosine


def prospective_score(sim: float, salience: float, weight: float = 0.5) -> float:
    """Gate zero/negative similarity and boost positive matches by salience."""
    for name, val in (("sim", sim), ("salience", salience), ("weight", weight)):
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise TypeError(f"{name} must be a finite number")
        if not math.isfinite(float(val)):
            raise ValueError(f"{name} must be finite")

    sim_f = float(sim)
    if sim_f <= 0.0:
        return 0.0
    salience_f = max(0.0, float(salience))
    return sim_f * (1.0 + float(weight) * salience_f)


__all__ = [
    "tokenize_mixed",
    "sparse_similarity",
    "pack_f32_vector",
    "unpack_f32_cosine",
    "prospective_score",
]
