"""Zero-dependency CJK-Bigram sparse matcher and float32 vector cosine utilities."""

from __future__ import annotations

from collections import Counter
import math
import re
import struct
from typing import Sequence

_MIXED_SEGMENT_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff]+|[A-Za-z0-9]+")


def tokenize_mixed(text: str) -> list[str]:
    """Tokenize mixed CJK/Latin text using contiguous CJK bigrams, single-char fallback, and lowercase ASCII terms."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if not text or not text.strip():
        return []

    tokens: list[str] = []
    for match in _MIXED_SEGMENT_RE.finditer(text):
        segment = match.group(0)
        first_char = segment[0]
        if "\u3400" <= first_char <= "\u9fff":
            if len(segment) == 1:
                tokens.append(segment)
            else:
                for idx in range(len(segment) - 1):
                    tokens.append(segment[idx : idx + 2])
        else:
            tokens.append(segment.lower())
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
