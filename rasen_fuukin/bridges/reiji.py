"""Lazy-imported CardBridge linking rasen-fuukin with Reiji-Maigo.

Strictly avoids top-level non-stdlib imports so rasen-fuukin stays 100%
standalone and clean-room compliant when ``reiji_maigo`` is not installed.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rasen_fuukin.cylinder.matcher import sparse_similarity, tokenize_mixed

_INACTIVE_CARD_STATUSES: frozenset[str] = frozenset(
    {"revoked", "superseded", "deleted", "archived"}
)


def _parse_iso(value: str) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = value.strip()
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _card_to_dict(card: Any) -> dict[str, Any] | None:
    if isinstance(card, Mapping):
        data = dict(card)
    elif hasattr(card, "to_dict") and callable(card.to_dict):
        raw = card.to_dict()
        if not isinstance(raw, Mapping):
            return None
        data = dict(raw)
    else:
        return None

    state = data.get("state")
    state_dict = dict(state) if isinstance(state, Mapping) else {}
    summary = (
        data.get("summary")
        or data.get("foresight_note")
        or state_dict.get("summary")
        or data.get("title")
        or ""
    )
    lifecycle_status = str(data.get("lifecycle_status") or "").strip()
    if lifecycle_status.lower() in _INACTIVE_CARD_STATUSES:
        resolved_status = lifecycle_status
    else:
        resolved_status = str(
            data.get("status")
            or state_dict.get("status")
            or lifecycle_status
            or "active"
        )
    valid_until = (
        data.get("valid_until")
        if data.get("valid_until") is not None
        else data.get("valid_to")
    )
    normalized: dict[str, Any] = {
        "card_id": str(data.get("card_id") or data.get("id") or ""),
        "domain": str(data.get("domain") or "proj"),
        "title": str(data.get("title") or summary or data.get("card_id") or ""),
        "summary": str(summary),
        "status": resolved_status,
        "tags": list(data.get("tags") or ()),
        "state": state_dict,
        "foresight_note": str(data.get("foresight_note") or ""),
        "foresight_until": data.get("foresight_until"),
        "cancel_cues": list(
            data.get("cancel_cues") or state_dict.get("cancel_cues") or ()
        ),
        "valid_from": data.get("valid_from"),
        "valid_until": valid_until,
    }
    if lifecycle_status:
        normalized["lifecycle_status"] = lifecycle_status
    if "salience" in data:
        normalized["salience"] = data["salience"]
    elif "salience" in state_dict:
        normalized["salience"] = state_dict["salience"]
    if "urgency" in data:
        normalized["urgency"] = data["urgency"]
    elif "urgency" in state_dict:
        normalized["urgency"] = state_dict["urgency"]
    if "not_before" in data:
        normalized["not_before"] = data["not_before"]
    elif "not_before" in state_dict:
        normalized["not_before"] = state_dict["not_before"]
    return normalized


def _card_search_text(card: Mapping[str, Any]) -> str:
    parts: list[str] = []
    for key in ("title", "summary", "foresight_note", "status"):
        val = card.get(key)
        if isinstance(val, str) and val.strip():
            parts.append(val.strip())
    tags = card.get("tags")
    if isinstance(tags, (list, tuple)):
        parts.extend(str(t) for t in tags if str(t).strip())
    state = card.get("state")
    if isinstance(state, Mapping):
        for val in state.values():
            if isinstance(val, str) and val.strip():
                parts.append(val.strip())
    return " ".join(parts)


class ReijiCardBridge:
    """Adapter implementing CardBridgeProtocol over a lazily imported ReijiMemoryEngine."""

    def __init__(
        self,
        *,
        engine: Any = None,
        home: Path | str | None = None,
        db_path: Path | str | None = None,
        load_plugins: bool = False,
    ) -> None:
        self._engine: Any = engine
        self._owns_engine: bool = engine is None
        self._home: Path | str | None = home
        self._db_path: Path | str | None = db_path
        self._load_plugins: bool = bool(load_plugins)
        self._import_failed: bool = False

    def _get_engine(self) -> Any | None:
        if self._engine is not None:
            return self._engine
        if self._import_failed:
            return None
        try:
            import reiji_maigo  # type: ignore[import-not-found]
        except ImportError:
            self._import_failed = True
            return None

        engine_cls = getattr(reiji_maigo, "ReijiMemoryEngine", None)
        if engine_cls is None:
            try:
                from reiji_maigo.engine import ReijiMemoryEngine  # type: ignore[import-not-found]
            except ImportError:
                self._import_failed = True
                return None
            engine_cls = ReijiMemoryEngine

        self._engine = engine_cls(
            home=self._home,
            db_path=self._db_path,
            load_plugins=self._load_plugins,
        )
        self._owns_engine = True
        return self._engine

    @property
    def is_available(self) -> bool:
        """Return True if a backing Reiji engine is attached or lazily importable."""
        return self._get_engine() is not None

    def close(self) -> None:
        """Close the underlying Reiji engine if owned by this bridge."""
        if self._engine is not None and self._owns_engine:
            close_fn = getattr(self._engine, "close", None)
            if callable(close_fn):
                close_fn()
            self._engine = None

    def _fetch_all_cards(self, engine: Any, *, domain: str | None = None) -> list[dict[str, Any]]:
        card_store = getattr(engine, "cards", None)
        raw_items: list[Any] = []

        if card_store is not None:
            for method_name in ("list_cards", "get_all_cards", "recall_cards"):
                method = getattr(card_store, method_name, None)
                if not callable(method):
                    continue
                try:
                    if method_name == "recall_cards":
                        raw_items = list(method(domain=domain, limit=200))
                    elif domain is not None:
                        raw_items = list(method(domain=domain))
                    else:
                        raw_items = list(method())
                    break
                except TypeError:
                    try:
                        raw_items = list(method())
                        break
                    except Exception:
                        continue
                except Exception:
                    continue

        if not raw_items and hasattr(engine, "list_cards") and callable(engine.list_cards):
            try:
                try:
                    raw_items = list(engine.list_cards(domain=domain))
                except TypeError:
                    raw_items = list(engine.list_cards())
            except Exception:
                raw_items = []

        if not raw_items:
            db = getattr(engine, "db", None)
            read_conn = getattr(db, "read_connection", None)
            get_card = (
                getattr(card_store, "get_card", None)
                if card_store is not None
                else None
            )
            if callable(read_conn) and callable(get_card):
                try:
                    with read_conn() as conn:
                        if domain is not None:
                            rows = conn.execute(
                                "SELECT card_id FROM memory_cards "
                                "WHERE lifecycle_status = 'active' AND domain = ? "
                                "ORDER BY card_id ASC",
                                (domain,),
                            ).fetchall()
                        else:
                            rows = conn.execute(
                                "SELECT card_id FROM memory_cards "
                                "WHERE lifecycle_status = 'active' "
                                "ORDER BY card_id ASC"
                            ).fetchall()
                    for row in rows:
                        cid = str(
                            row["card_id"]
                            if isinstance(row, Mapping) or hasattr(row, "keys")
                            else row[0]
                        )
                        card_obj = get_card(cid)
                        if card_obj is not None:
                            raw_items.append(card_obj)
                except Exception:
                    raw_items = []

        normalized: list[dict[str, Any]] = []
        for item in raw_items:
            converted = _card_to_dict(item)
            if converted is None:
                continue
            if domain is not None and converted.get("domain") != domain:
                continue
            normalized.append(converted)
        return normalized

    def recall_cards(
        self,
        query: str,
        *,
        domain: str | None = None,
        top_k: int = 5,
    ) -> list[dict[str, Any]]:
        """Recall relevant Reiji cards for MGR deduplication and self-cancellation."""
        if top_k <= 0:
            return []
        engine = self._get_engine()
        if engine is None:
            return []

        candidates: list[dict[str, Any]] = []
        tokens = tokenize_mixed(query)
        recall_limit = max(top_k * 4, 20)

        card_store = getattr(engine, "cards", None)
        if card_store is not None and hasattr(card_store, "recall_cards") and callable(card_store.recall_cards):
            try:
                recalled = card_store.recall_cards(
                    query_tags=tokens[:12] or None,
                    domain=domain,
                    limit=recall_limit,
                )
                for item in recalled or ():
                    converted = _card_to_dict(item)
                    if converted is not None:
                        candidates.append(converted)
            except TypeError:
                pass
            except Exception:
                pass

        if not candidates and tokens:
            reiji_recall = getattr(engine, "recall_cards", None)
            if not callable(reiji_recall) and card_store is not None:
                reiji_recall = getattr(card_store, "recall_level1", None)
            if callable(reiji_recall):
                try:
                    recalled = reiji_recall(
                        domain,
                        tokens[:12],
                        min_tag_hits=1,
                        top_k=recall_limit,
                    )
                    for item in recalled or ():
                        converted = _card_to_dict(item)
                        if converted is not None:
                            candidates.append(converted)
                except TypeError:
                    pass
                except Exception:
                    pass

        if not candidates:
            candidates = self._fetch_all_cards(engine, domain=domain)

        if not query.strip():
            return candidates[:top_k]

        scored: list[tuple[float, dict[str, Any]]] = []
        for card in candidates:
            text = _card_search_text(card)
            score = sparse_similarity(query, text)
            if score > 0.0:
                scored.append((score, card))

        scored.sort(key=lambda pair: (-pair[0], pair[1].get("card_id", "")))
        if scored:
            return [card for _, card in scored[:top_k]]
        return []

    def list_foresight_cards(
        self,
        *,
        now_iso: str | None = None,
    ) -> list[dict[str, Any]]:
        """List active Reiji cards carrying a foresight_until horizon."""
        engine = self._get_engine()
        if engine is None:
            return []

        now_dt = _parse_iso(now_iso) if isinstance(now_iso, str) else None
        candidate_cards: list[dict[str, Any]] | None = None

        if hasattr(engine, "list_foresight_cards") and callable(engine.list_foresight_cards):
            try:
                try:
                    direct = engine.list_foresight_cards(now_iso=now_iso)
                except TypeError:
                    direct = engine.list_foresight_cards()
                if direct is not None:
                    candidate_cards = [
                        c
                        for c in (_card_to_dict(item) for item in direct)
                        if c is not None
                    ]
            except Exception:
                candidate_cards = None

        if candidate_cards is None:
            candidate_cards = self._fetch_all_cards(engine)

        results: list[dict[str, Any]] = []
        for card in candidate_cards:
            status = str(card.get("status") or "").strip().lower()
            if status in _INACTIVE_CARD_STATUSES:
                continue
            until_raw = card.get("foresight_until")
            if not isinstance(until_raw, str) or not until_raw.strip():
                continue
            if now_dt is not None:
                until_dt = _parse_iso(until_raw)
                if until_dt is not None and now_dt > until_dt:
                    continue
            results.append(card)
        return results

    def record_intention_resolved(
        self,
        intent: Mapping[str, Any],
        *,
        now_iso: str | None = None,
    ) -> bool:
        """Write a resolved/enacted intention summary back into Reiji-Maigo turns.

        Prefers ``engine.append_turn("rasen:resolved", "assistant", summary_text,
        origin_trust="assistant", sanitize=True)`` and falls back to
        ``engine.record_turn(...)``. Returns ``False`` without raising when no
        writable Reiji engine interface is available or the write fails.
        """
        if isinstance(intent, Mapping):
            data = dict(intent)
        elif hasattr(intent, "to_dict") and callable(intent.to_dict):
            raw = intent.to_dict()
            if not isinstance(raw, Mapping):
                return False
            data = dict(raw)
        else:
            return False

        intent_id = str(data.get("intent_id") or "").strip()
        title = str(data.get("title") or "").strip()
        domain = str(data.get("domain") or "").strip()
        status = str(data.get("status") or "enacted").strip() or "enacted"
        evidence_note = str(data.get("evidence_note") or "").strip()
        scope = str(data.get("scope") or "").strip()
        source_card_id = str(data.get("source_card_id") or "").strip()
        resolved_at = str(now_iso or data.get("updated_at") or "").strip()

        if not any((intent_id, title, evidence_note, scope)):
            return False

        meta_parts: list[str] = []
        if intent_id:
            meta_parts.append(f"intent_id={intent_id}")
        meta_parts.append(f"status={status}")
        if domain:
            meta_parts.append(f"domain={domain}")
        if source_card_id:
            meta_parts.append(f"source_card_id={source_card_id}")
        if resolved_at:
            meta_parts.append(f"at={resolved_at}")

        summary_parts: list[str] = [f"[rasen:resolved] ({', '.join(meta_parts)})"]
        if title:
            summary_parts.append(title)
        if evidence_note:
            summary_parts.append(f"evidence: {evidence_note}")
        elif scope:
            summary_parts.append(scope)
        summary_text = " | ".join(summary_parts)

        try:
            engine = self._get_engine()
        except Exception:
            return False
        if engine is None:
            return False

        append_turn = getattr(engine, "append_turn", None)
        if callable(append_turn):
            for call in (
                lambda: append_turn(
                    "rasen:resolved",
                    "assistant",
                    summary_text,
                    origin_trust="assistant",
                    sanitize=True,
                ),
                lambda: append_turn("rasen:resolved", "assistant", summary_text),
                lambda: append_turn(
                    session_id="rasen:resolved",
                    role="assistant",
                    content=summary_text,
                ),
            ):
                try:
                    call()
                    return True
                except TypeError:
                    continue
                except Exception:
                    break

        record_turn = getattr(engine, "record_turn", None)
        if callable(record_turn):
            for call in (
                lambda: record_turn(
                    "rasen:resolved",
                    "assistant",
                    summary_text,
                    origin_trust="assistant",
                    sanitize=True,
                ),
                lambda: record_turn("rasen:resolved", "assistant", summary_text),
                lambda: record_turn(role="assistant", content=summary_text),
                lambda: record_turn(summary_text),
            ):
                try:
                    call()
                    return True
                except TypeError:
                    continue
                except Exception:
                    return False

        return False


class ReijiBridgePlugin:
    """RasenKernel plugin registering a ReijiCardBridge into the card_bridge provider slot."""

    name: str = "reiji_bridge"

    def __init__(
        self,
        *,
        bridge: ReijiCardBridge | None = None,
        engine: Any = None,
        home: Path | str | None = None,
        db_path: Path | str | None = None,
    ) -> None:
        self.bridge: ReijiCardBridge = (
            bridge
            if bridge is not None
            else ReijiCardBridge(engine=engine, home=home, db_path=db_path)
        )

    def register_providers(self, kernel: Any) -> Any:
        return kernel.register_providers(
            card_bridge=self.bridge,
            name=self.name,
            default=True,
            replace=True,
        )


__all__ = [
    "ReijiBridgePlugin",
    "ReijiCardBridge",
]
