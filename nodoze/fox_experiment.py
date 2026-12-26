"""Fox 的离线诊断。读取 fox_entities.py 的输出，运行原算法并分开报告覆盖、排序和过滤量。
在项目根运行 python3 -B nodoze/fox_experiment.py。结果不包含 IP 或用户名。
"""
from __future__ import annotations

import csv
import json
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
from math import prod

from fox_entities import DEST, iter_events
from nodoze import Event, Graph, History, algorithm1, algorithm2, algorithm3

ORIGIN = int(datetime(2022, 1, 15, tzinfo=timezone.utc).timestamp())
DAY, SPAN, LIMIT, GAP, THRESHOLD = 86400, 1800, 3, 0.05, 0.8
INFERRED = 'Web 请求（服务端推断）'


def collapse(events):
    # 同一秒、同方向与同关系的步骤在算法一中可互换。保留所有 aid。
    # 只压缩待测段。历史按主机统计；校正段也展开，不改采样权重。
    ids = defaultdict(list)
    for e in events:
        ids[e.time, e.src, e.dst, e.rel].append(int(e.id.split('/', 1)[0]))
    groups, steps = {}, []
    for t,s,d,r in sorted(ids):
        key = str(len(steps))
        steps.append(Event(key,t,s,d,r))
        groups[key] = ids[t,s,d,r]
    return Graph(steps, SPAN), groups


def _fit_day(db, include, day):
    hist, proxy, active = [], [], []
    for e in iter_events(db,include_inferred=include):
        dt = e.time-ORIGIN
        if 0 <= dt < 2*DAY:
            hist.append(replace(e,time=dt))
        elif 2*DAY <= dt < 3*DAY:
            proxy.append(e)
        elif (day-15)*DAY <= dt < (day-14)*DAY:
            active.append(e)
    history=History(hist,2)
    control=Graph(proxy,SPAN)
    # 仅为敏感性分析。输入为 17 日全部可用步骤，不把它们断定为误报。
    sample=[]
    means, factors=algorithm2(control, list(control.edges), LIMIT, 1, history, sample_log=sample)
    fit=dict(history_steps=len(hist),reference_steps=len(proxy),reference_alerts=len({e.id.split('/')[0] for e in proxy}),
             means=means,factors=factors,length_samples=Counter(len(p) for _,p,_ in sample))
    return history, fit, collapse(active)


def analyze(graph, groups, history, factors):
    """每个步骤分别作为中心运行算法 1/3。同一 aid 的两条邮件关系取最高分。
    同桶的非中心步骤有多份时只重复同分路径，不改变最高分和算法 3 的分差。
    """
    scores=defaultdict(dict)
    examples={}
    top=Counter()
    behavior=Counter()
    # 按中心步骤计算。只统计能否接续，不把两个不同路径拼接成一条。
    for key,e in graph.edges.items():
        rows=algorithm1(graph,key,LIMIT,history)
        detail=history.explain(e,{})
        single=1-detail['regularity']
        prev=any(p['ids'][0]!=key for p in rows)
        post=any(p['ids'][-1]!=key for p in rows)
        triple=any(len(p['ids'])==3 for p in rows)
        paths=sum(prod(len(groups[j]) for j in p['ids'] if j!=key) for p in rows)
        result={}
        for name,params in [('raw',{}),('proxy',factors)]:
            for p in rows:
                p['score']=min(1.,p['AS']*params.get(len(p['ids']),1.))
            selected=algorithm3(rows,GAP)
            result[name]=max(p['score'] for p in rows)
            # 中心桶只取当前告警，其他桶按实际重数还原为步骤。
            result[name+'_steps']=1+sum(len(groups[q]) for q in selected if q!=key)
            result[name+'_trimmed']=len(selected)<len({q for p in rows for q in p['ids']})
        if e.rel==INFERRED:
            top[e.src,e.dst]+=len(groups[key])
            behavior[e.src,e.dst]=detail
        for aid in groups[key]:
            a=scores[aid]
            for j,value in dict(single=single,prev=prev,post=post,triple=triple,**result).items():
                a[j]=max(a.get(j,value),value)
        if len(groups[key])<12:
            examples[key]=dict(center=groups[key],utc=datetime.fromtimestamp(e.time,timezone.utc).strftime('%H:%M:%S'),
                               paths=paths,prev=prev,post=post,raw=result['raw'],proxy=result['proxy'],
                               merged_steps_raw=result['raw_steps'],merged_steps_proxy=result['proxy_steps'],
                               before=sorted({a for p in rows for i in p['ids'][:p['ids'].index(key)] for a in groups[i]})[:20])
    peak={}
    if top:
        pair, n=top.most_common(1)[0]
        peak=dict(steps=n,**{k:v for k,v in behavior[pair].items() if k!='event'})
    return scores,examples,peak


def stats(samples):
    c=Counter()
    for s in samples:
        c['scored']+=1
        for k in ('single','raw','proxy'):
            c[k+'_full']+=int(s[k]==1)
            c[k+'_kept']+=int(s[k]>THRESHOLD)
        for k in ('prev','post','triple','raw_trimmed','proxy_trimmed'):
            c[k]+=int(s[k])
        c['both']+=int(s['prev'] and s['post'])
        c['linked']+=int(s['prev'] or s['post'])
        c['raw_vs_single']+=int(abs(s['raw']-s['single'])>1e-12)
        c['raw_flip']+=int((s['single']>THRESHOLD)!=(s['raw']>THRESHOLD))
        c['proxy_vs_raw']+=int(abs(s['raw']-s['proxy'])>1e-12)
        c['proxy_flip']+=int((s['proxy']>THRESHOLD)!=(s['raw']>THRESHOLD))
    return c


def evaluate(db, include, day=18, output_dir=None):
    if day not in (18,19):
        raise ValueError("诊断日仅支持 1 月 18 日和 19 日")
    start=ORIGIN+(day-15)*DAY
    history,fit,(graph,groups)=_fit_day(db,include,day)
    scores,examples,peak=analyze(graph,groups,history,fit['factors'])
    # 结果冻结后才读取 event_label，副本没有产生新的评分步骤。
    labels=dict(db.execute('SELECT aid,event_label FROM alerts WHERE ts>=? AND ts<?',
                           (start,start+DAY)))
    by_lab=defaultdict(list)
    for aid,s in scores.items():
        by_lab[labels[aid]].append(s)
    records=Counter(labels.values())
    by_lab={lab:dict(records=n,scored=0)|dict(stats(by_lab[lab])) for lab,n in records.items()}
    web=[v for v in examples.values() if any(labels[i]=='webshell_cmd' for i in v['center'])]
    # 固定分数后核对判定变化。额外阈值只用于敏感性分析，不用于选择参数。
    sensitivity=[]
    for cut in (THRESHOLD,0.99,0.999):
        for mode in ('single','raw','proxy'):
            dropped=[i for i,s in scores.items() if s[mode]<=cut]
            sensitivity.append(dict(above=cut,mode=mode,excluded=len(dropped),
                                    named_excluded=sum(labels[i]!='-' for i in dropped)))
    excluded=[aid for aid,s in scores.items() if s['raw']<=THRESHOLD]
    removed=[]
    by_action=Counter()
    for i in sorted(excluded):
        ts,action=db.execute('SELECT ts,action FROM alerts WHERE aid=?',(i,)).fetchone()
        by_action[action]+=1
        removed.append([i,datetime.fromtimestamp(ts,timezone.utc).isoformat(),labels[i],action,
                        *(scores[i][m] for m in ('single','raw','proxy'))])
    if include and output_dir is not None:
        # 保存原始路径分不高于阈值的记录。仅写本地，不包含告警原文或端点。
        with (output_dir/f'excluded_2022-01-{day}.csv').open('w',encoding='utf-8-sig',newline='') as stream:
            writer=csv.writer(stream)
            writer.writerow(['aid','time_utc','event_label','action','single','raw','proxy'])
            writer.writerows(removed)
    return dict(day=day,sensitivity=sensitivity,excluded_by_action=by_action,
                include_inferred=include,fit=fit,test_steps=sum(map(len,groups.values())),
                buckets=len(groups),raw_records=len(labels),summary=stats(scores.values()),
                named=stats(s for i,s in scores.items() if labels[i]!='-'),
                named_score_counts={k:Counter(str(round(s[k],8)) for i,s in scores.items() if labels[i]!='-')
                                    for k in ('single','raw','proxy')},
                distinct_scores={k:len({round(s[k],12) for s in scores.values()}) for k in ('single','raw','proxy')},
                histogram={k:Counter(str(round(s[k],8)) for s in scores.values()) for k in ('single','raw','proxy')},
                by_label=by_lab,webshell=web,main_web=peak)


def main():
    from fox_connectivity import connectivity
    results={'config':dict(utc='2022-01',history=[15,16],proxy_reference=17,diagnostic=18,additional_day=19,
                           limit=LIMIT,seconds=SPAN,gap=GAP,keep_above=THRESHOLD)}
    with closing(sqlite3.connect((DEST/'fox.sqlite3').resolve().as_uri()+'?mode=ro',uri=True)) as db:
        results['connectivity']=connectivity(db)
        results['coverage'] = dict(db.execute("""SELECT layer,count(DISTINCT aid) FROM edges GROUP BY layer"""))
        results['coverage']['day18_no_duplicates'] = db.execute(
            """SELECT count(*) FROM alerts WHERE duplicate_of IS NULL AND ts>=? AND ts<?""",
            (ORIGIN+3*DAY, ORIGIN+4*DAY)).fetchone()[0]
        results['daily']=list(db.execute("""SELECT date(ts,'unixepoch') AS dt,count(*),sum(event_label<>'-'),
                               count(duplicate_of) FROM alerts GROUP BY dt"""))
        for name,include,day in [('with_web',True,18),('without_web',False,18),('day19',True,19)]:
            results[name]=evaluate(db,include,day,DEST)
            print(name,results[name]['summary'])
    target=DEST/'experiment.json'
    target.write_text(json.dumps(results,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(target)


if __name__=='__main__':
    main()
