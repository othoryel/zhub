"""Deterministic strategy ranking and crash-safe scan transactions."""
import json
import statistics
import time
from pathlib import Path


def successes(results):
    return {(service, p['url']) for service, points in results.items() for p in points if p['ok']}


def healthy(results):
    return bool(results) and all(points and all(p['ok'] for p in points) for points in results.values())


def score(results):
    points = [p for group in results.values() for p in group]
    complete = sum(bool(group) and all(p['ok'] for p in group) for group in results.values())
    latency = statistics.median([p.get('ms') or 0 for p in points if p['ok']]) if any(p['ok'] for p in points) else float('inf')
    return (sum(p['ok'] for p in points), complete, -latency)


def comparison_summary(results, strategy):
    points = [p for group in results.values() for p in group]
    successful = [p.get('ms') for p in points if p.get('ok') and p.get('ms') is not None]
    return {
        'strategy': strategy,
        'passed': sum(bool(p.get('ok')) for p in points),
        'total': len(points),
        'services_ok': sum(bool(points) and all(p.get('ok') for p in points) for points in results.values()),
        'services_total': len(results),
        'median_ms': statistics.median(successful) if successful else None,
    }


def conservative(first, second):
    """An endpoint must pass both rounds; rank by the slower observation."""
    result = {}
    for service, points in first.items():
        others = {p['url']: p for p in second.get(service, [])}
        result[service] = []
        for p in points:
            q = others.get(p['url'], {'ok': False})
            result[service].append(dict(p, ok=p['ok'] and q['ok'], ms=max(p.get('ms') or 0, q.get('ms') or 0)))
    return result


class ScanCancelled(RuntimeError): pass


class StrategyEngine:
    def interrupted(self):
        if self.cancel.is_set(): raise ScanCancelled('Проверка отменена')

    def _order_candidates(self, candidates):
        favorites = set(self.state.get('favorites') or ())
        ratings = self.state.get('ratings') or {}
        if not favorites and not ratings:
            return candidates

        def key(indexed):
            idx, item = indexed
            sid = item['id']
            fav_rank = 0 if sid in favorites else 1
            rating = ratings.get(sid) or {}
            if rating.get('ok') and rating.get('ms') is not None:
                return (fav_rank, 0, float(rating['ms']), idx)
            return (fav_rank, 1, float('inf'), idx)

        return [item for _, item in sorted(enumerate(candidates), key=key)]

    def _confirm_and_commit(self, item, baseline, before, previous, before_summary, only, settle_delay=0.0):
        if settle_delay > 0:
            time.sleep(settle_delay)
        confirmed = conservative(self.check(), self.check())
        self.interrupted()
        if not successes(baseline) <= successes(confirmed):
            return False
        if not only and not (score(confirmed)[0] > score(baseline)[0] or (healthy(baseline) and score(confirmed) > score(baseline))):
            return False
        if only and not healthy(confirmed):
            return False
        after_summary = comparison_summary(confirmed, item['name'])
        comparison = {'before': before_summary, 'after': after_summary}
        self.save_undo(before, previous)
        self.state['strategy'] = item['id']
        self.state['results'] = confirmed
        self.state['undo_comparison'] = comparison
        self.save()
        # Commit point: no journal means the persisted selection is intentional.
        self.clear_transaction()
        q = score(confirmed)
        self.log(f"Выбрана {item['name']}: {q[0]} адресов доступны. Медиана {round(-q[2])} мс.", comparison=comparison)
        return True

    def failover(self, only=None, force=False, quick=False, settle_delay=0.0):
        if self.state['mode'] != 'zapret': raise RuntimeError('Сначала включи режим zapret')
        if not self.zapret_running(): raise RuntimeError('Служба zapret остановлена. Включи её перед проверкой.')
        self.cancel.clear()
        baseline = self.check()
        self.interrupted()
        if only is None and not force and healthy(baseline):
            self.log('Все адреса выбранных сервисов доступны'); return
        if not self.control_available():
            self.log('Контрольные сайты недоступны. Стратегия сохранена.'); return
        items = self.strategy_items()
        candidates = [s for s in items if s['id'] != self.state['strategy']]
        if only:
            candidates = [s for s in items if s['id'] == only]
            if not candidates: raise ValueError('Стратегия не найдена')
        else:
            candidates = self._order_candidates(candidates)
        before = self.config_path.read_text(encoding='utf-8')
        previous = self.state['strategy']
        strategy_names = {item['id']: item['name'] for item in items}
        before_summary = comparison_summary(baseline, strategy_names.get(previous, previous))
        base_successes = successes(baseline)
        base_score = score(baseline)
        self.write_transaction({'config': before, 'strategy': previous})
        committed = False
        ranked = []
        self.state['scan'] = {'running': True, 'done': 0, 'total': len(candidates), 'current': '', 'started': time.time()}
        self.save()
        try:
            for i, item in enumerate(candidates):
                self.interrupted()
                self.busy = 'Проверка: ' + item['name']
                self.state['scan'].update(current=item['name'], done=i)
                self.save()
                try:
                    self.apply_strategy(item)
                    if settle_delay > 0:
                        time.sleep(settle_delay)
                    first = self.check(); self.interrupted()
                    first_quality = score(first)
                    if not (base_successes <= successes(first)) or (not only and first_quality[0] < base_score[0]):
                        self.state['ratings'][item['id']] = {
                            'ok': False, 'time': time.time(), 'passed': first_quality[0],
                            'total': sum(map(len, first.values())), 'ms': -first_quality[2] if first_quality[0] else None,
                            'error': '', 'results': first, 'pruned': True}
                        self.state['scan']['done'] = i + 1; self.save()
                        continue
                    second = self.check(); self.interrupted()
                    result = conservative(first, second)
                    quality = score(result)
                    self.state['ratings'][item['id']] = {
                        'ok': healthy(result), 'time': time.time(), 'passed': quality[0],
                        'total': sum(map(len, result.values())), 'ms': -quality[2] if quality[0] else None,
                        'error': '', 'results': result}
                    # No candidate may regress an endpoint which worked at scan start.
                    if base_successes <= successes(result):
                        ranked.append((quality, item))
                        if quick and not only and healthy(result):
                            self.busy = 'Подтверждение: ' + item['name']; self.save()
                            if self._confirm_and_commit(item, baseline, before, previous, before_summary, only, settle_delay=0.0):
                                committed = True
                                self.state['scan']['done'] = i + 1
                                self.save()
                                break
                except ScanCancelled: raise
                except Exception as e:
                    self.state['ratings'][item['id']] = {'ok': False, 'time': time.time(), 'error': str(e)[:200]}
                    self.log('Не удалось проверить '+item['name']+': '+str(e)[:160])
                self.state['scan']['done'] = i+1; self.save()
            self.interrupted()
            if not committed:
                for quality, item in sorted(ranked, key=lambda x:x[0], reverse=True):
                    if not only and not (quality[0] > base_score[0] or (healthy(baseline) and quality > base_score)): continue
                    self.busy = 'Подтверждение: '+item['name']; self.save()
                    try:
                        self.apply_strategy(item)
                        if self._confirm_and_commit(item, baseline, before, previous, before_summary, only, settle_delay=settle_delay):
                            committed = True
                            break
                    except ScanCancelled: raise
                    except Exception as e:self.log('Подтверждение не удалось: '+str(e)[:180])
            if not committed:self.log('Улучшения без потери доступности нет. Возвращаю исходную стратегию.')
        finally:
            try:
                if not committed:
                    # Keep the transaction if restoring/restarting fails: startup retries recovery.
                    try:self.restore_config(before)
                    except Exception as e:
                        self.log('Не удалось восстановить предыдущую конфигурацию. Она будет восстановлена при следующем запуске службы: '+str(e)[:160])
                        raise
                    self.state['strategy'] = previous
                    self.state['results'] = baseline
                    self.save(); self.clear_transaction()
            finally:
                self.state['scan']['running'] = False; self.state['scan']['finished'] = time.time()
                self.save()
