"""Official hybrid matcher plugin combining sparse cosine, colloquial aliases, and PPR diffusion via RRF."""

from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Mapping, Sequence
import math
import re
from threading import RLock
from typing import Any

from rasen_fuukin.core.kernel import RasenKernel
from rasen_fuukin.cylinder.matcher import sparse_similarity, tokenize_mixed
from rasen_fuukin.plugins.ppr import personalized_pagerank

PLUGIN_NAME: str = "hybrid_matcher"

_ASCII_WORD_RE = re.compile(r"[a-z0-9]+")
_PURE_ASCII_ALNUM_RE = re.compile(r"^[a-z0-9]+$")
_CJK_CHAR_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff]")

DEFAULT_ALIASES: dict[str, tuple[str, ...]] = {
    "tts": (
        "tts",
        "indextts",
        "语音合成",
        "声音克隆",
        "语音克隆",
        "声音合成",
        "配音",
        "朗读",
        "voice clone",
        "speech synthesis",
        "text to speech",
    ),
    "asr": (
        "asr",
        "whisper",
        "语音识别",
        "语音转文字",
        "听写",
        "speech to text",
        "transcription",
    ),
    "pr": (
        "pr",
        "pull request",
        "mr",
        "merge request",
        "合并请求",
        "拉取请求",
        "代码审查",
        "代码评审",
        "code review",
    ),
    "ci": (
        "ci",
        "ci/cd",
        "cicd",
        "pipeline",
        "github actions",
        "build test",
        "流水线",
        "构建测试",
        "持续集成",
        "自动构建",
        "回归测试",
    ),
    "cache": (
        "cache",
        "kv",
        "kv cache",
        "prompt cache",
        "warmth",
        "缓存",
        "余温",
        "预热",
        "热缓存",
        "提示缓存",
    ),
    "deploy": (
        "deploy",
        "release",
        "rollout",
        "发布",
        "部署",
        "上线",
        "发版",
    ),
    "bug": (
        "bug",
        "issue",
        "hotfix",
        "crash",
        "缺陷",
        "故障",
        "报错",
        "异常",
        "崩溃",
        "排障",
        "热修",
    ),
    "test": (
        "test",
        "unittest",
        "pytest",
        "smoke test",
        "单测",
        "单元测试",
        "冒烟测试",
        "验收测试",
    ),
    "db": (
        "db",
        "database",
        "sqlite",
        "sql",
        "schema",
        "migration",
        "数据库",
        "落盘",
        "持久化",
        "迁移",
    ),
    "auth": (
        "auth",
        "oauth",
        "token",
        "jwt",
        "secret",
        "鉴权",
        "认证",
        "登录",
        "权限",
        "令牌",
        "密钥",
    ),
    "doc": (
        "doc",
        "docs",
        "readme",
        "changelog",
        "文档",
        "说明",
        "手册",
        "变更日志",
    ),
    "perf": (
        "perf",
        "performance",
        "latency",
        "benchmark",
        "profiler",
        "性能",
        "延迟",
        "吞吐",
        "压测",
        "剖析",
    ),
    "security": (
        "security",
        "audit",
        "vuln",
        "cve",
        "sandbox",
        "安全",
        "审计",
        "漏洞",
        "脱敏",
        "沙箱",
        "隐私",
    ),
    "memory": (
        "memory",
        "recall",
        "记忆",
        "召回",
        "回忆",
        "归档",
        "冷库",
        "记忆卡",
    ),
    "intent": (
        "intent",
        "todo",
        "reminder",
        "承诺",
        "待办",
        "提醒",
        "意图",
        "约定",
        "低语",
    ),
    "schedule": (
        "schedule",
        "cron",
        "timer",
        "ddl",
        "deadline",
        "定时",
        "日程",
        "排期",
        "截止",
        "闹钟",
    ),
    "companion": (
        "companion",
        "partner",
        "伴侣",
        "陪伴",
        "搭档",
        "关怀",
        "问候",
    ),
    "refactor": (
        "refactor",
        "cleanup",
        "重构",
        "拆解",
        "解耦",
        "模块化",
        "微内核",
    ),
}


def _normalize_term(value: str) -> str:
    if not isinstance(value, str):
        raise TypeError("Term must be a string")
    return " ".join(value.strip().lower().split())


def _compile_boundary_pattern(phrase: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![a-z0-9]){re.escape(phrase)}(?![a-z0-9])")


def _counter_cosine(left: Counter[str], right: Counter[str]) -> float:
    if not left or not right:
        return 0.0
    smaller, larger = (left, right) if len(left) <= len(right) else (right, left)
    dot = math.fsum(
        count * larger[key] for key, count in smaller.items() if key in larger
    )
    if dot <= 0.0:
        return 0.0
    norm_left = math.sqrt(math.fsum(count * count for count in left.values()))
    norm_right = math.sqrt(math.fsum(count * count for count in right.values()))
    denom = norm_left * norm_right
    if denom <= 0.0:
        return 0.0
    score = dot / denom
    if score <= 0.0:
        return 0.0
    if score >= 1.0:
        return 1.0
    return score


class HybridRasenMatcher:
    """RRF-normalized matcher fusing lexical sparse cosine, colloquial aliases, and PPR co-occurrence diffusion."""

    name: str = PLUGIN_NAME

    def __init__(
        self,
        *,
        aliases: Mapping[str, Sequence[str]] | None = None,
        include_default_aliases: bool = True,
        damping: float = 0.85,
        ppr_iters: int = 12,
        rrf_k: float = 0.5,
        sparse_weight: float = 1.0,
        alias_weight: float = 0.85,
        ppr_weight: float = 0.70,
        max_tags_per_observation: int = 24,
        max_graph_nodes: int = 512,
        max_neighbors_per_node: int = 64,
        ppr_cache_size: int = 64,
    ) -> None:
        for label, value in (
            ("max_tags_per_observation", max_tags_per_observation),
            ("max_graph_nodes", max_graph_nodes),
            ("max_neighbors_per_node", max_neighbors_per_node),
            ("ppr_cache_size", ppr_cache_size),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{label} must be a positive int")
        self._max_tags_per_observation = max_tags_per_observation
        self._max_graph_nodes = max_graph_nodes
        self._max_neighbors_per_node = max_neighbors_per_node
        self._ppr_cache_size = ppr_cache_size
        self._graph_version = 0
        self._graph_lock = RLock()
        self._ppr_cache: dict[tuple[int, frozenset[str]], dict[str, float]] = {}
        if isinstance(damping, bool) or not isinstance(damping, (int, float)):
            raise TypeError("damping must be a float in [0.0, 1.0]")
        if not math.isfinite(float(damping)) or not (0.0 <= float(damping) <= 1.0):
            raise ValueError("damping must be within [0.0, 1.0]")
        if isinstance(ppr_iters, bool) or not isinstance(ppr_iters, int) or ppr_iters < 0:
            raise ValueError("ppr_iters must be a non-negative int")
        if isinstance(rrf_k, bool) or not isinstance(rrf_k, (int, float)):
            raise TypeError("rrf_k must be a non-negative finite number")
        if not math.isfinite(float(rrf_k)) or float(rrf_k) < 0.0:
            raise ValueError("rrf_k must be finite and non-negative")

        for label, val in (
            ("sparse_weight", sparse_weight),
            ("alias_weight", alias_weight),
            ("ppr_weight", ppr_weight),
        ):
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise TypeError(f"{label} must be a positive finite number")
            if not math.isfinite(float(val)) or float(val) <= 0.0:
                raise ValueError(f"{label} must be finite and positive")

        self._damping: float = float(damping)
        self._ppr_iters: int = int(ppr_iters)
        self._rrf_k: float = float(rrf_k)
        self._sparse_weight: float = float(sparse_weight)
        self._alias_weight: float = float(alias_weight)
        self._ppr_weight: float = float(ppr_weight)

        # Canonical concept -> registered phrase set.
        self._aliases: dict[str, set[str]] = {}
        # Fast reverse lookup tables partitioned by safe matching strategy.
        self._ascii_word_to_canonicals: dict[str, set[str]] = {}
        self._boundary_phrase_patterns: dict[str, tuple[re.Pattern[str], set[str]]] = {}
        self._cjk_phrase_to_canonicals: dict[str, set[str]] = {}

        # Weighted undirected tag co-occurrence graph stored as symmetric adjacency map.
        self._graph: dict[str, dict[str, float]] = {}
        self._graph_boundary_patterns: dict[str, re.Pattern[str]] = {}
        self._graph_cjk_nodes: set[str] = set()

        if include_default_aliases:
            for canonical, phrases in DEFAULT_ALIASES.items():
                self.register_alias(canonical, *phrases)

        if aliases is not None:
            if not isinstance(aliases, Mapping):
                raise TypeError("aliases must be a mapping of canonical -> phrases")
            for canonical, phrases in aliases.items():
                if isinstance(phrases, (str, bytes, bytearray)):
                    raise TypeError(
                        f"Alias phrases for {canonical!r} must be a sequence of strings"
                    )
                self.register_alias(canonical, *phrases)

    def register_alias(self, canonical: str, *phrases: str) -> None:
        """Register one or more colloquial phrases under a canonical concept key."""
        canon = _normalize_term(canonical)
        if not canon:
            raise ValueError("canonical must be a non-empty string")

        bucket = self._aliases.setdefault(canon, set())
        all_phrases = (canon, *phrases)
        for raw_phrase in all_phrases:
            phrase = _normalize_term(raw_phrase)
            if not phrase:
                continue
            bucket.add(phrase)
            self._index_phrase(canon, phrase)

    def _index_phrase(self, canonical: str, phrase: str) -> None:
        if _CJK_CHAR_RE.search(phrase):
            self._cjk_phrase_to_canonicals.setdefault(phrase, set()).add(canonical)
        elif _PURE_ASCII_ALNUM_RE.match(phrase):
            self._ascii_word_to_canonicals.setdefault(phrase, set()).add(canonical)
        else:
            existing = self._boundary_phrase_patterns.get(phrase)
            if existing is None:
                self._boundary_phrase_patterns[phrase] = (
                    _compile_boundary_pattern(phrase),
                    {canonical},
                )
            else:
                existing[1].add(canonical)

    def _index_graph_node(self, node: str) -> None:
        if node not in self._graph:
            if len(self._graph) >= self._max_graph_nodes:
                return
            self._graph[node] = {}
            self._graph_version += 1
            self._ppr_cache.clear()
        if _CJK_CHAR_RE.search(node):
            self._graph_cjk_nodes.add(node)
        elif not _PURE_ASCII_ALNUM_RE.match(node) and node not in self._graph_boundary_patterns:
            self._graph_boundary_patterns[node] = _compile_boundary_pattern(node)

    def observe_cooccurrence(self, tags: Sequence[str], weight: float = 1.0) -> None:
        """Update the bidirectional tag co-occurrence graph with an observed tag group."""
        if isinstance(tags, (str, bytes, bytearray)) or not isinstance(tags, Sequence):
            raise TypeError("tags must be a sequence of strings")
        if isinstance(weight, bool) or not isinstance(weight, (int, float)):
            raise TypeError("weight must be a positive finite number")
        w = float(weight)
        if not math.isfinite(w) or w <= 0.0:
            raise ValueError("weight must be finite and positive")

        # Resolve each tag entry to its normalized tag and any matched canonical concepts.
        normalized_tags = dict.fromkeys(_normalize_term(tag) for tag in tags)
        normalized_tags.pop("", None)
        slot_nodes: list[set[str]] = []
        for tag in list(normalized_tags)[:self._max_tags_per_observation]:
            resolved: set[str] = {tag}
            matched_concepts = self._extract_concepts(tag)
            resolved.update(matched_concepts.keys())
            slot_nodes.append(resolved)

        if len(slot_nodes) < 2:
            return

        with self._graph_lock:
            for idx in range(len(slot_nodes)):
                for jdx in range(idx + 1, len(slot_nodes)):
                    for src in sorted(slot_nodes[idx]):
                        for dst in sorted(slot_nodes[jdx]):
                            if src == dst:
                                continue
                            self._index_graph_node(src)
                            self._index_graph_node(dst)
                            if src not in self._graph or dst not in self._graph:
                                continue
                            if dst not in self._graph[src]:
                                weakest = [
                                    (node, min(self._graph[node], key=self._graph[node].get))
                                    for node in (src, dst)
                                    if len(self._graph[node]) >= self._max_neighbors_per_node
                                ]
                                if any(self._graph[node][other] >= w for node, other in weakest):
                                    continue
                                for node, other in weakest:
                                    del self._graph[node][other]
                                    del self._graph[other][node]
                            self._graph[src][dst] = self._graph[src].get(dst, 0.0) + w
                            self._graph[dst][src] = self._graph[dst].get(src, 0.0) + w
                            self._graph_version += 1
                            self._ppr_cache.clear()

    def _extract_concepts(self, text: str) -> Counter[str]:
        lowered = text.lower()
        concepts: Counter[str] = Counter()

        ascii_words = set(_ASCII_WORD_RE.findall(lowered))
        for word in ascii_words:
            canonicals = self._ascii_word_to_canonicals.get(word)
            if canonicals:
                for canon in canonicals:
                    concepts[canon] += 1

        for pattern, canonicals in self._boundary_phrase_patterns.values():
            if pattern.search(lowered):
                for canon in canonicals:
                    concepts[canon] += 1

        if _CJK_CHAR_RE.search(lowered):
            for phrase, canonicals in self._cjk_phrase_to_canonicals.items():
                if phrase in lowered:
                    for canon in canonicals:
                        concepts[canon] += 1

        return concepts

    def _extract_graph_nodes(self, text: str, concepts: Counter[str]) -> set[str]:
        if not self._graph:
            return set()

        lowered = text.lower()
        found: set[str] = set()

        for canon in concepts:
            if canon in self._graph:
                found.add(canon)

        for token in tokenize_mixed(text):
            if token in self._graph:
                found.add(token)

        for word in _ASCII_WORD_RE.findall(lowered):
            if word in self._graph:
                found.add(word)

        for node, pattern in self._graph_boundary_patterns.items():
            if pattern.search(lowered):
                found.add(node)

        if self._graph_cjk_nodes and _CJK_CHAR_RE.search(lowered):
            for node in self._graph_cjk_nodes:
                if node in lowered:
                    found.add(node)

        return found

    def _ppr_scores(self, nodes: set[str]) -> dict[str, float]:
        with self._graph_lock:
            key = (self._graph_version, frozenset(nodes))
            scores = self._ppr_cache.pop(key, None)
            if scores is None:
                scores = personalized_pagerank(
                    self._graph, {node: 1.0 for node in nodes},
                    damping=self._damping, iters=self._ppr_iters,
                )
                if len(self._ppr_cache) >= self._ppr_cache_size:
                    del self._ppr_cache[next(iter(self._ppr_cache))]
            self._ppr_cache[key] = scores
            return scores

    def _ppr_diffusion_similarity(
        self,
        q_nodes: set[str],
        d_nodes: set[str],
    ) -> float:
        if not q_nodes or not d_nodes or not self._graph:
            return 0.0

        q_scores = self._ppr_scores(q_nodes)
        forward_mass = math.fsum(q_scores.get(node, 0.0) for node in d_nodes)
        if forward_mass <= 0.0:
            return 0.0

        d_scores = self._ppr_scores(d_nodes)
        reverse_mass = math.fsum(d_scores.get(node, 0.0) for node in q_nodes)
        if reverse_mass <= 0.0:
            return 0.0

        score = 0.5 * (forward_mass + reverse_mass)
        if score <= 0.0:
            return 0.0
        if score >= 1.0:
            return 1.0
        return score

    def _rrf_channel(self, score: float, weight: float) -> float:
        """Continuous Reciprocal Rank Fusion contribution w / (k + 1/s) = w*s / (1 + k*s)."""
        if score <= 0.0:
            return 0.0
        clamped = 1.0 if score >= 1.0 else score
        return (weight * clamped) / (1.0 + self._rrf_k * clamped)

    def _fuse_rrf(
        self,
        sparse_score: float,
        alias_score: float,
        ppr_score: float,
    ) -> float:
        # Zero-false-positive sovereignty: strictly 0.0 when all three channels miss.
        if sparse_score <= 0.0 and alias_score <= 0.0 and ppr_score <= 0.0:
            return 0.0

        fused_raw = math.fsum(
            (
                self._rrf_channel(sparse_score, self._sparse_weight),
                self._rrf_channel(alias_score, self._alias_weight),
                self._rrf_channel(ppr_score, self._ppr_weight),
            )
        )
        # Normalize against a top-ranked lexical channel so exact text stays at 1.0.
        norm_unit = self._sparse_weight / (1.0 + self._rrf_k)
        score = fused_raw / norm_unit if norm_unit > 0.0 else 0.0
        if not math.isfinite(score) or score <= 0.0:
            return 0.0
        if score >= 1.0:
            return 1.0
        return score

    def explain(self, query: str, document: str) -> dict[str, Any]:
        """Return detailed per-channel breakdown and fused RRF similarity score."""
        if not isinstance(query, str) or not isinstance(document, str):
            raise TypeError("query and document must be strings")
        if not query.strip() or not document.strip():
            return {
                "score": 0.0,
                "sparse_score": 0.0,
                "alias_score": 0.0,
                "ppr_score": 0.0,
                "query_concepts": [],
                "document_concepts": [],
                "query_graph_nodes": [],
                "document_graph_nodes": [],
            }

        sparse_score = sparse_similarity(query, document)
        q_concepts = self._extract_concepts(query)
        d_concepts = self._extract_concepts(document)
        alias_score = _counter_cosine(q_concepts, d_concepts)

        with self._graph_lock:
            q_nodes = self._extract_graph_nodes(query, q_concepts)
            d_nodes = self._extract_graph_nodes(document, d_concepts)
            ppr_score = self._ppr_diffusion_similarity(q_nodes, d_nodes)

        fused = self._fuse_rrf(sparse_score, alias_score, ppr_score)
        return {
            "score": fused,
            "sparse_score": sparse_score,
            "alias_score": alias_score,
            "ppr_score": ppr_score,
            "query_concepts": sorted(q_concepts.keys()),
            "document_concepts": sorted(d_concepts.keys()),
            "query_graph_nodes": sorted(q_nodes),
            "document_graph_nodes": sorted(d_nodes),
        }

    def similarity(self, query: str, document: str) -> float:
        """Compute RRF-fused similarity in [0.0, 1.0]; strictly 0.0 on zero channel hits."""
        return float(self.explain(query, document)["score"])

    def export_aliases(self) -> dict[str, list[str]]:
        """Return a deterministic JSON-serializable snapshot of registered aliases."""
        return {
            canonical: sorted(phrases)
            for canonical, phrases in sorted(self._aliases.items())
        }

    def graph_stats(self) -> dict[str, int]:
        """Return node and undirected edge counts of the co-occurrence graph."""
        with self._graph_lock:
            return {
                "nodes": len(self._graph),
                "edges": sum(len(neighbors) for neighbors in self._graph.values()) // 2,
            }


class HybridMatcherPlugin:
    """Official matcher slot plugin registering HybridRasenMatcher and the 'matcher' CLI command."""

    name: str = PLUGIN_NAME

    def __init__(
        self,
        *,
        matcher: HybridRasenMatcher | None = None,
        aliases: Mapping[str, Sequence[str]] | None = None,
    ) -> None:
        self.name = PLUGIN_NAME
        self.matcher: HybridRasenMatcher = (
            matcher if matcher is not None else HybridRasenMatcher(aliases=aliases)
        )

    def register_providers(self, kernel: RasenKernel) -> None:
        """Register HybridRasenMatcher as the default 'matcher' provider."""
        kernel.register_providers(
            name=self.name,
            matcher=self.matcher,
            default=True,
        )

    def register_cli(self, kernel: RasenKernel) -> None:
        """Register the 'matcher' CLI command onto the microkernel."""
        kernel.register_cli(
            "matcher",
            self.handle_cli,
            help_text=(
                "Score query/document similarity and inspect hybrid matcher aliases "
                "or co-occurrence graph status."
            ),
        )

    def handle_cli(self, argv: Sequence[str] | None = None) -> dict[str, Any]:
        """Execute matcher CLI subcommands ('status', 'aliases', 'score')."""
        args_list = list(argv) if argv is not None else ["status"]
        if not args_list:
            args_list = ["status"]

        parser = argparse.ArgumentParser(prog="matcher", add_help=False)
        subparsers = parser.add_subparsers(dest="command")

        subparsers.add_parser("status")
        subparsers.add_parser("aliases")

        score_parser = subparsers.add_parser("score")
        score_parser.add_argument("query")
        score_parser.add_argument("document")

        parsed = parser.parse_args(args_list)
        if parsed.command == "score":
            return self.matcher.explain(parsed.query, parsed.document)
        if parsed.command == "aliases":
            exported = self.matcher.export_aliases()
            return {
                "plugin": self.name,
                "alias_groups": len(exported),
                "aliases": exported,
            }
        stats = self.matcher.graph_stats()
        return {
            "plugin": self.name,
            "alias_groups": len(self.matcher.export_aliases()),
            "graph_nodes": stats["nodes"],
            "graph_edges": stats["edges"],
        }


def create_plugin() -> HybridMatcherPlugin:
    """Plugin factory returning a fresh HybridMatcherPlugin instance."""
    return HybridMatcherPlugin()


__all__ = [
    "DEFAULT_ALIASES",
    "PLUGIN_NAME",
    "HybridMatcherPlugin",
    "HybridRasenMatcher",
    "create_plugin",
]
