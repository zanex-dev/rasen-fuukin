from concurrent.futures import ThreadPoolExecutor
from queue import Queue
from threading import Barrier, Event, get_ident
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from rasen_fuukin.bridges.star_panel import StarPanelBridgePlugin
from rasen_fuukin.core.contracts import WhisperThought
from rasen_fuukin.fuzetsu.reservoir import ThoughtReservoir
from rasen_fuukin.plugins import hybrid_matcher
from rasen_fuukin.storage.sqlite_pool import RasenSQLiteHub


class TestWave2B(unittest.TestCase):
    def test_graph_budgets_normalization_and_validation(self):
        matcher = hybrid_matcher.HybridRasenMatcher(
            max_tags_per_observation=8, max_graph_nodes=12, max_neighbors_per_node=4,
        )
        matcher.observe_cooccurrence([' TAG0 ', 'tag0', ''] + [f'tag{i}' for i in range(100)])
        self.assertEqual(matcher.graph_stats()['nodes'], 8)
        for offset in (8, 16):
            matcher.observe_cooccurrence([f'tag{i}' for i in range(offset, offset + 100)])
        self.assertEqual(matcher.graph_stats()['nodes'], 12)
        self.assertLessEqual(matcher.graph_stats()['edges'], 12 * 4 // 2)
        for src, neighbors in matcher._graph.items():
            self.assertLessEqual(len(neighbors), 4)
            for dst, weight in neighbors.items():
                self.assertEqual(matcher._graph[dst][src], weight)
        dst = next(iter(matcher._graph['tag0']))
        before = matcher._graph['tag0'][dst]
        matcher.observe_cooccurrence(['tag0', dst], weight=2)
        self.assertEqual(matcher._graph['tag0'][dst], before + 2)
        for name in ('max_tags_per_observation', 'max_graph_nodes', 'max_neighbors_per_node', 'ppr_cache_size'):
            for value in (True, 0, -1, 1.5, '8', None):
                with self.subTest(name=name, value=value), self.assertRaises((TypeError, ValueError)):
                    hybrid_matcher.HybridRasenMatcher(**{name: value})
        with self.assertRaises(TypeError):
            matcher.observe_cooccurrence(['tag0'] * 8 + [None])

    def test_neighbor_replacement_is_symmetric_and_aliases_obey_node_cap(self):
        matcher = hybrid_matcher.HybridRasenMatcher(max_graph_nodes=4, max_neighbors_per_node=1)
        matcher.observe_cooccurrence(['a', 'b'], weight=2)
        matcher.observe_cooccurrence(['c', 'd'], weight=4)
        matcher.observe_cooccurrence(['a', 'c'], weight=3)
        self.assertEqual(matcher._graph['a'], {'b': 2})
        self.assertEqual(matcher._graph['c'], {'d': 4})
        matcher.observe_cooccurrence(['a', 'c'], weight=5)
        self.assertEqual(matcher._graph, {'a': {'c': 5}, 'b': {}, 'c': {'a': 5}, 'd': {}})
        matcher.observe_cooccurrence(['unknown', 'a'], weight=10)
        self.assertNotIn('unknown', matcher._graph)
        aliases = hybrid_matcher.HybridRasenMatcher(
            aliases={f'concept{i}': ['shared'] for i in range(10)}, max_graph_nodes=3,
        )
        aliases.observe_cooccurrence(['shared', 'other'])
        self.assertLessEqual(aliases.graph_stats()['nodes'], 3)

    def test_ppr_reuse_version_invalidation_and_bounded_cache(self):
        matcher = hybrid_matcher.HybridRasenMatcher(ppr_cache_size=6)
        matcher.observe_cooccurrence([f'tag{i}' for i in range(10)])
        with patch.object(hybrid_matcher, 'personalized_pagerank', wraps=hybrid_matcher.personalized_pagerank) as ppr:
            scores = [matcher.similarity('TAG0', f'tag{i}') for i in range(1, 6)]
            self.assertEqual(ppr.call_count, 6)
            self.assertEqual(sum(set(c.args[1]) == {'tag0'} for c in ppr.call_args_list), 1)
            self.assertTrue(all(0 <= score <= 1 for score in scores))
            self.assertAlmostEqual(matcher.similarity('tag1', 'tag0'), scores[0])
            self.assertEqual(ppr.call_count, 6)
            for i in range(6, 10):
                matcher.similarity('tag0', f'tag{i}')
            self.assertEqual(ppr.call_count, 10)
            self.assertEqual(sum(set(c.args[1]) == {'tag0'} for c in ppr.call_args_list), 1)
            version = matcher._graph_version
            matcher.observe_cooccurrence(['tag0', 'tag1'])
            self.assertGreater(matcher._graph_version, version)
            matcher.similarity('tag0', 'tag1')
            self.assertEqual(ppr.call_count, 12)
            matcher.similarity('tag0 tag1', 'tag2 tag3')
            matcher.similarity('tag0 tag2', 'tag1 tag3')
            matcher.similarity('tag0 tag3', 'tag1 tag2')
            self.assertLessEqual(len(matcher._ppr_cache), 6)

    def test_reservoir_scores_without_lock_and_consumes_once(self):
        with RasenSQLiteHub(':memory:') as hub:
            barrier = Barrier(2)
            def similarity(_context, _candidate):
                self.assertFalse(hub.connection.in_transaction)
                barrier.wait(timeout=3)
                return 1.0
            reservoir = ThoughtReservoir(':memory:', similarity, hub=hub)
            reservoir.deposit(WhisperThought('one', 'intent', 'proj', 'deploy', {}, (), 0.8))
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _: reservoir.surface_for_context('deploy', top_k=1), range(2)))
            self.assertEqual(sorted(map(len, results)), [0, 1])
            self.assertEqual(reservoir.get('one').status, 'surfaced')
            reservoir.close()
            self.assertFalse(hub.is_closed)

    def test_cache_eviction_serializes_invalidation_and_concurrent_hit(self):
        for capacity in (64, 1):
            with self.subTest(capacity=capacity), RasenSQLiteHub(':memory:') as hub:
                matcher = hybrid_matcher.HybridRasenMatcher(ppr_cache_size=capacity)
                matcher.observe_cooccurrence([f'tag{i}' for i in range(8)])
                matcher.similarity('tag1', 'tag1')
                for bits in range(1, capacity):
                    matcher.similarity('tag0', ' '.join(f'tag{i+1}' for i in range(6) if bits & (1 << i)))
                checking, changed = Event(), Event()
                class PausedCache(dict):
                    def __len__(self):
                        checking.set()
                        assert not changed.wait(0.1), 'cache changed during eviction'
                        return super().__len__()
                matcher._ppr_cache = PausedCache(matcher._ppr_cache)
                reservoir = ThoughtReservoir(':memory:', matcher.similarity, hub=hub)
                reservoir.deposit(WhisperThought('race', 'intent', 'proj', 'tag1', {}, (), 1.0))
                def race():
                    assert checking.wait(3), 'eviction check not reached'
                    if capacity == 64:
                        matcher.observe_cooccurrence(['tag0', 'tag7'])
                    else:
                        matcher.similarity('tag1', 'tag1')
                    changed.set()
                with ThreadPoolExecutor(max_workers=1) as pool:
                    racing = pool.submit(race)
                    hits = reservoir.surface_for_context('tag7 tag1', consume=True)
                    racing.result(timeout=3)
                self.assertEqual([(t.thought_id, reservoir.get(t.thought_id).status) for t, _ in hits], [('race', 'surfaced')])
    def test_reservoir_skips_lost_candidate_and_fills_top_k(self):
        with RasenSQLiteHub(':memory:') as hub:
            def similarity(_context, _candidate):
                reservoir.resolve_thought('a', status='dismissed')
                return 1.0
            reservoir = ThoughtReservoir(':memory:', similarity, hub=hub)
            for tid in ('a', 'b', 'c'):
                reservoir.deposit(WhisperThought(tid, 'intent', 'proj', 'deploy', {}, (), 0.8))
            hits = reservoir.surface_for_context('deploy', top_k=1)
            self.assertEqual([t.thought_id for t, _ in hits], ['b'])
            self.assertEqual(reservoir.get('a').status, 'dismissed')
            self.assertEqual(reservoir.get('c').status, 'pending')

    def test_async_buttons_dispatch_busy_error_and_destroyed_window(self):
        class TclError(Exception):
            pass
        callbacks, widgets, writes = Queue(), [], []
        caller = get_ident()
        def widget(*_args, **kwargs):
            obj = MagicMock()
            obj.curselection.return_value = ()
            obj.set.side_effect = lambda *_: writes.append(get_ident())
            widgets.append((obj, kwargs))
            return obj
        tk = SimpleNamespace(**{name: widget for name in ('Frame', 'Label', 'StringVar', 'Entry', 'Listbox', 'Button')}, END='end', TclError=TclError)
        engine = MagicMock()
        plugin = StarPanelBridgePlugin(engine=engine)
        snapshot = dict(radar={}, intentions=dict(active_items=[], total=0), whispers=dict(items=[]), approvals=dict(items=[]), card_bridge_connected=False)
        with patch.dict('sys.modules', tkinter=tk), patch.object(plugin, 'collect_deck_snapshot', return_value=snapshot), patch.object(plugin, '_format_header_badge', return_value=''):
            frame = plugin.build_tab(None)
            frame.after.side_effect = lambda delay, fn: callbacks.put((delay, fn))
            tick = next(kw['command'] for _, kw in widgets if kw.get('text') == 'Tick')
            ingest = next(kw['command'] for _, kw in widgets if kw.get('text') == '\u62fe\u706b')
            entered, release = Event(), Event()
            self.addCleanup(release.set)
            workers = []
            def work():
                workers.append(get_ident())
                entered.set()
                if not release.wait(3):
                    raise TimeoutError('test worker not released')
                return {}
            engine.idle_tick.side_effect = work
            tick()
            self.assertTrue(entered.wait(3))
            ingest()
            engine.ingest_turn.assert_not_called()
            release.set()
            # The synchronous API's refresh hook and action completion both marshal to Tk.
            for _ in range(2):
                delay, finish = callbacks.get(timeout=3)
                self.assertEqual(delay, 0)
                finish()
            self.assertEqual(len(workers), 1)
            self.assertNotEqual(workers[0], caller)
            self.assertEqual(set(writes), {caller})
            self.assertEqual(frame._rasen_status_var.set.call_args.args[0], 'Tick \u5df2\u5b8c\u6210')
            engine.idle_tick.side_effect = ValueError('broken')
            tick()
            callbacks.get(timeout=3)[1]()
            self.assertIn('broken', frame._rasen_status_var.set.call_args.args[0])
            tick()
            _, finish = callbacks.get(timeout=3)
            frame.winfo_exists.return_value = False
            before = len(writes)
            finish()
            self.assertEqual(len(writes), before)
            frame._rasen_refresh()
            frame.winfo_exists.return_value = True
            tick()
            _, finish = callbacks.get(timeout=3)
            frame.winfo_exists.side_effect = TclError('destroyed')
            finish()
            frame._rasen_refresh()
            before = engine.idle_tick.call_count
            tick()
            self.assertEqual(engine.idle_tick.call_count, before)
