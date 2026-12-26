"""复查 Fox 分数为何集中在 1 分。不会修改主实验、标签、阈值或历史库。
在建图并运行实验后执行 python3 -B nodoze/fox_score_audit.py。
对照仅将 IP 的两个稳定度因子替换为乘法单位元，保留其他权重和 M。
"""
from collections import Counter
from contextlib import closing
from dataclasses import replace
import json
import sqlite3

from fox_entities import DEST, iter_events
from fox_experiment import DAY, INFERRED, LIMIT, ORIGIN, THRESHOLD, collapse
from nodoze import History, algorithm1


def prepare(db, day):
    start = ORIGIN + (day - 15) * DAY
    history = []

    def active():
        for event in iter_events(db, include_inferred=True):
            if ORIGIN <= event.time < ORIGIN + 2 * DAY:
                history.append(replace(event, time=event.time - ORIGIN))
            elif start <= event.time < start + DAY:
                yield event

    graph, groups = collapse(active())
    return History(history, 2), graph, groups


def score(graph, groups, history):
    """每个 aid 可能有多个步骤。分类优先标记 M=0，以免对满分重复计数。"""
    pairs = Counter()
    for k, e in graph.edges.items():
        if e.rel == INFERRED:
            pairs[e.src, e.dst] += len(groups[k])
    top = pairs.most_common(1)[0][0] if pairs else None
    ip_only = {x: (1., 1.) for e in graph.edges.values()
               for x in (e.src, e.dst) if x.startswith('IP[')}
    result = {}
    for k, e in graph.edges.items():
        raw = algorithm1(graph, k, LIMIT, history)
        control = algorithm1(graph, k, LIMIT, history, ip_only)
        if [p['ids'] for p in raw] != [p['ids'] for p in control]:
            raise ValueError('对照组的路径发生了变化')
        detail = history.explain(e, {})
        values = (1 - detail['regularity'], max(p['AS'] for p in raw),
                  1 - history.explain(e, ip_only)['regularity'], max(p['AS'] for p in control),
                  detail['M'] == 0, any(d['M'] == 0 for p in raw for d in p['details']),
                  e.rel == INFERRED and (e.src, e.dst) == top)
        for aid in groups[k]:
            old = result.get(aid)
            result[aid] = values if old is None else tuple(map(max, old, values))
    return result


def report(scores, labels):
    fields = ('single', 'path', 'single_no_ip_stability', 'path_no_ip_stability')
    out = {}
    for subset in ('all', 'unnamed', 'main_web'):
        causes, events = Counter(), Counter()
        modes = {key: Counter(full=0, excluded=0, named_excluded=0) for key in fields}
        for aid, values in scores.items():
            label = labels[aid]
            if subset == 'unnamed' and label != '-' or subset == 'main_web' and not values[6]:
                continue
            events[label] += 1
            if values[4]:
                causes['center_unseen'] += 1
            elif values[0] == 1:
                causes['center_seen_zero_weight'] += 1
            else:
                causes['center_below_one'] += 1
            if values[5]:
                causes['any_path_unseen'] += 1
            for key, val in zip(fields, values):
                modes[key]['full'] += val == 1
                modes[key]['excluded'] += val <= THRESHOLD
                modes[key]['named_excluded'] += val <= THRESHOLD and label != '-'
        out[subset] = dict(n=sum(events.values()), labels=events, causes=causes, modes=modes)
    return out


def main():
    reference = json.loads((DEST / 'experiment.json').read_text(encoding='utf-8'))
    result = {}
    with closing(sqlite3.connect((DEST / 'fox.sqlite3').resolve().as_uri() + '?mode=ro', uri=True)) as db:
        for day, key in [(18, 'with_web'), (19, 'day19')]:
            hist, graph, groups = prepare(db, day)
            scores = score(graph, groups, hist)
            start = ORIGIN + (day - 15) * DAY
            labels = dict(db.execute('SELECT aid, event_label FROM alerts WHERE ts>=? AND ts<?',
                                     (start, start + DAY)))
            results = report(scores, labels)
            for subset, section in [('all', reference[key]['summary']),
                                    ('unnamed', reference[key]['by_label']['-'])]:
                for name, prefix in [('single', 'single'), ('path', 'raw')]:
                    m = results[subset]['modes'][name]
                    if (results[subset]['n'], m['full'], m['excluded']) != (
                            section['scored'], section[prefix + '_full'],
                            section['scored'] - section[prefix + '_kept']):
                        raise ValueError('未能复核主实验，请检查输入与实验配置')
            result[str(day)] = results
            del scores, hist, graph, groups
    path = DEST / 'score_audit.json'
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(path)


if __name__ == '__main__':
    main()
