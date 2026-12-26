"""从 Fox 三个文件生成五类实体和带时间的有向关系。只需 Python 3.10+。

源告警均可按 aid 回到标签行。event_label 不参与节点提取、关系判断或分组。
行为边和背景引用分层，同一个 aid 内的两段流关系不能当作连续行为。
"""
from __future__ import annotations

import csv
import json
import re
import sqlite3
from bisect import bisect_left
from collections import Counter, defaultdict, deque
from contextlib import closing
from functools import lru_cache
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory

from fox_inputs import FAST, OUT, SRC, extract
from nodoze import Event

DEST = OUT / "entities"
SCHEMA = """
CREATE TABLE nodes(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL, UNIQUE(kind,key));
CREATE TABLE alerts(
    aid INTEGER PRIMARY KEY, ts INTEGER NOT NULL, short TEXT NOT NULL, event_label TEXT NOT NULL,
    source TEXT NOT NULL, line INTEGER NOT NULL, observer INTEGER NOT NULL REFERENCES nodes,
    pid_node INTEGER REFERENCES nodes, action TEXT, detail TEXT, duplicate_of INTEGER REFERENCES alerts);
CREATE TABLE edges(aid INTEGER NOT NULL REFERENCES alerts, src INTEGER NOT NULL REFERENCES nodes,
    dst INTEGER NOT NULL REFERENCES nodes, rel TEXT NOT NULL, layer TEXT NOT NULL CHECK(layer IN ('behavior','context')));
CREATE TABLE flows(aid INTEGER PRIMARY KEY REFERENCES alerts, node INTEGER NOT NULL REFERENCES nodes,
    protocol TEXT NOT NULL, flow_id TEXT NOT NULL);
CREATE TABLE sessions(aid INTEGER PRIMARY KEY REFERENCES alerts, proc INTEGER NOT NULL REFERENCES nodes,
    usr INTEGER NOT NULL REFERENCES nodes, session_id INTEGER NOT NULL);
CREATE VIEW behavior_edges AS
    SELECT e.*,a.ts,a.short FROM edges e JOIN alerts a USING(aid) WHERE e.layer='behavior';
"""
PROC = re.compile(r'\bmpid=(\d+)|\bpid[ =](\d+)|\b[\w.-]+\[(\d+)\]:|\bx-pid="(\d+)"')
PARENT = re.compile(r'\bppid=(\d+)')
MAIL = re.compile(r'\buser=<([^>]+)>')
CLIENT = re.compile(r'\[client ([\d.]+):(\d+)\]')
ACCESS = re.compile(r'^(?:\S+:\d+\s+)?([\d.]+)\s')
AUDIT = re.compile(r'\btype=([A-Z_]+) msg=audit\(([\d.]+:\d+)\)')
COMMAND = re.compile(r'\bCOMMAND=(\S+)')
FILE = [(re.compile(r'\bexe="(/[^"]+)"'), '可执行映像'),
        (re.compile(r'\bname="(/[^"]+)"'), 'AppArmor 配置对象')]
PHP = re.compile(r'\bin (/\S+) on line\b')
QUERY = re.compile(r'\bquery\[[^\]]+\].* from ([\d.]+)$')
FORWARD = re.compile(r'\bforwarded .* to ([\d.]+)$')
ADDRESS = re.compile(r'\baddr=([\d.]+)\b')


@lru_cache(maxsize=8192)
def endpoint(s):
    try:
        ip = IPv4Address(s)
        return None if ip.is_loopback or ip.is_unspecified else str(ip)
    except ValueError:
        return None


def match(pattern, raw):
    found = re.search(pattern, raw)
    return found.group(1) if found else None


def flow_fields(d):
    """严格有向，顺序固定。没有完整四元组就不建立 Netflow。"""
    try:
        src, dst = endpoint(d.get('src_ip')), endpoint(d.get('dest_ip'))
        sp, dp = int(d['src_port']), int(d['dest_port'])
    except (KeyError, ValueError, TypeError):
        return None
    if src and dst and 0 <= sp <= 65535 and 0 <= dp <= 65535:
        return src, sp, dst, dp
    return None


def network_match(z, host, kind):
    # fast.log 与 EVE 两种表示用微秒时间、采集器、签名、协议及端口严格配对。
    if kind == 'fast':
        m = FAST.fullmatch(z['full_log'])
        if not m:
            raise ValueError("fast.log 格式变化")
        return (host, z['@timestamp'], *m.groups())
    d = z['data']
    a = d['alert']
    return (host, z['@timestamp'], str(a['gid']), str(a['signature_id']), str(a['rev']),
            a['signature'], d['proto'], d['src_ip'], str(d['src_port']), d['dest_ip'], str(d['dest_port']))


class Builder:
    def __init__(self, db):
        self.db = db
        self.ids = {}
        self.fast = defaultdict(deque)
        self.eve = defaultdict(deque)
        self.mail = {}
        self.sessions = {}
        self.net = defaultdict(list)
        self.errors = []
        self.audit_paths = self.no_pid_http = self.http_total = 0
        self.dns_sources = set()
        self.flow_endpoints = set()
        self.triples = Counter()

    def node(self, kind, *key):
        k = (kind, key)
        if k not in self.ids:
            self.ids[k] = len(self.ids) + 1
            self.db.execute('INSERT INTO nodes VALUES(?,?,?)',
                            (self.ids[k], kind, json.dumps(key, ensure_ascii=False, separators=(',', ':'))))
        return self.ids[k]

    def record(self, aid, src, line, z, label_row):
        (t, host, title), _, kind, loc = extract(z, src)
        if (t,host,title) != (int(label_row['time']),label_row['ip'],label_row['name']):
            raise ValueError(f'{src} 第 {line} 行与标签不匹配')
        obs = self.node('IP', host)
        raw = z.get('full_log','') if src == 'wazuh' else z['LogData']['RawLogData'][0]
        d = z.get('data', {})
        proc = detail = duplicate = flow = session = None
        action = label_row['short']
        edges = set()

        def edge(a, b, rel, layer='behavior'):
            if a and b:
                edges.add((aid, a, b, rel, layer))

        def ip(s):
            val = endpoint(s)
            return self.node('IP', val) if val else None

        if kind == 'fast':
            self.fast[network_match(z,host,kind)].append(aid)
            action = 'IDS 告警副本'
        elif kind == 'eve':
            self.eve[network_match(z,host,kind)].append(aid)
            fields = flow_fields(d)
            if fields:
                s, sp, dest, dp = fields
                fid = self.node('Netflow', *fields)
                self.flow_endpoints.update((s,dest))
                self.net[s,sp,dest].append(t)
                flow = (aid, fid, d['proto'], str(d['flow_id']))
                action = '网络通信'
                edge(ip(s), fid, '发送到流')
                edge(fid, ip(dest), '流指向目标')
        elif 'access' in loc and ('apache2/' in loc or 'horde/' in loc):
            # Apache 访问行没有进程或双端端口。客户端 → 日志主机仅作代理关系。
            s = d.get('srcip') or match(ACCESS,raw)
            self.http_total += 1
            if not PROC.search(raw):
                self.no_pid_http += 1
            action = 'Web 访问'
            edge(ip(s), obs, 'Web 请求（服务端推断）')
        else:
            found = PROC.search(raw)
            if found:
                proc = self.node('Process',host,int(next(v for v in found.groups() if v)))
            if '/audit/' in loc:
                self.audit_paths += raw.count('type=PATH ')
                meta = AUDIT.search(raw)
                if meta:
                    action, detail = meta.groups()
                parent = match(PARENT,raw)
                if parent and proc:
                    edge(self.node('Process',host,int(parent)),proc,'父进程关系','context')
                if proc:
                    for pattern, rel in FILE:
                        path = match(pattern,raw)
                        if path:
                            edge(proc,self.node('File',path),rel,'context')
                    remote = match(ADDRESS,raw)
                    if remote and action in {'USER_AUTH','USER_LOGIN'}:
                        edge(ip(remote),proc,'远程认证')
            elif 'imap-login:' in raw or 'pop3-login:' in raw:
                name = match(MAIL,raw)
                remote = ip(match(r'\brip=([\d.]+)',raw))
                if name:
                    usr = self.node('User',name)
                    token = match(r'\bsession=<([^>]+)>',raw)
                    if proc and 'mpid=' in raw and token and 'Login:' in raw:
                        sid = self.sessions.setdefault((host,token),len(self.sessions)+1)
                        session = (aid,proc,usr,sid)
                        # Dovecot 的同一登录常被三个文件同时记录。所有告警仍然保留。
                        duplicate = self.mail.setdefault((host,raw),aid)
                        if duplicate == aid:
                            duplicate = None
                        action = '邮件登录'
                        edge(usr,proc,'登录邮件会话')
                        edge(remote,proc,'连接邮件会话')
                    elif 'auth failed' in raw:
                        action = '邮件认证失败'
                        edge(usr,obs,'邮件认证失败')
            elif loc.endswith('dnsmasq.log'):
                client = match(QUERY,raw)
                upstream = match(FORWARD,raw)
                if client and proc:
                    self.dns_sources.add(client)
                    action = 'DNS 查询'
                    edge(ip(client),proc,action)
                elif upstream and proc:
                    action = 'DNS 转发'
                    edge(proc,ip(upstream),action)
            elif 'error' in loc and proc:
                client = CLIENT.search(raw)
                if client:
                    s, sp = client.groups()
                    self.errors.append((t,s,int(sp),host,label_row['event_label']))
                    action = 'Web 请求被拒绝' if 'AH01630:' in raw else 'Web 请求报错'
                    edge(ip(s),proc,action)
                for path in set(PHP.findall(raw)):
                    edge(proc,self.node('File',path),'PHP 报错位置','context')
            elif loc.endswith('/auth.log'):
                if 'sshd[' in raw and proc and d.get('srcip'):
                    action = 'SSH 登录' if 'Accepted ' in raw else 'SSH 连接尝试'
                    edge(ip(d['srcip']),proc,action)
                elif 'su[' in raw:
                    action = '切换用户或会话'
                elif 'sudo:' in raw:
                    cmd = match(COMMAND,raw)
                    action = 'sudo 命令请求' if cmd else 'sudo 会话'
                    # 请求的程序名作为属性，不能替代实际执行事件。
                    detail = cmd
            elif 'openvpn.log' in loc:
                client = match(r'/([\d.]+):\d+',raw)
                if client:
                    edge(ip(client),obs,'VPN 会话记录')
            elif loc.endswith('system.cpu.log'):
                action = 'CPU 监控'
            elif 'HORDE:' in raw and proc:
                remote = match(r'\((?:Host: )?([\d.]+)\)',raw)
                if remote:
                    edge(ip(remote),proc,'Web 邮件认证')
        self.db.execute('INSERT INTO alerts VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                        (aid,t,label_row['short'],label_row['event_label'],src,line,obs,proc,action,detail,duplicate))
        if flow:
            self.db.execute('INSERT INTO flows VALUES(?,?,?,?)',flow)
        if session:
            self.db.execute('INSERT INTO sessions VALUES(?,?,?,?)',session)
        if not duplicate and edges:
            self.db.executemany('INSERT INTO edges VALUES(?,?,?,?,?)',sorted(edges))

    def align(self):
        updates = []
        for k, ids in self.fast.items():
            if len(ids)!=len(self.eve[k]):
                raise ValueError("fast.log 与 EVE 未完全配对")
            updates.extend(zip(self.eve[k],ids))
        if len(updates)!=sum(map(len,self.eve.values())):
            raise ValueError('EVE 事件存在未匹配的副本')
        self.db.executemany('UPDATE alerts SET duplicate_of=? WHERE aid=?',updates)
        for times in self.net.values():
            times.sort()
        # 仅作诊断。三字段加时间并非四元组，不因匹配而建立边。
        for t,s,sp,host,lab in self.errors:
            if lab not in ('dirb','wpscan'):
                continue
            times = self.net.get((s,sp,host),[])
            self.triples['examined']+=1
            self.triples['tuple_present']+=int(bool(times))
            self.triples['within_30min']+=int(bisect_left(times,t-1800)<bisect_left(times,t+1801))


def ingest(db, folder=SRC):
    db.execute('PRAGMA foreign_keys=ON')
    db.executescript(SCHEMA)
    g = Builder(db)
    aid = 0
    with (folder/'fox_alerts.txt').open(encoding='utf-8',newline='') as f:
        labels = csv.DictReader(f)
        for source in ('wazuh','aminer'):
            with (folder/f'fox_{source}.json').open(encoding='utf-8') as stream:
                for line,text in enumerate(stream,1):
                    aid += 1
                    row = next(labels,None)
                    if not row:
                        raise ValueError('缺少告警标签行')
                    g.record(aid,source,line,json.loads(text),row)
        if next(labels,None) is not None:
            raise ValueError('发现多余的标签行')
    g.align()
    db.executescript("""
    CREATE INDEX by_aid ON edges(aid,layer);
    CREATE INDEX by_src ON edges(src,dst);
    CREATE INDEX by_dst ON edges(dst,src);
    CREATE INDEX by_proc ON alerts(pid_node,ts);
    CREATE INDEX by_label ON alerts(event_label);
    CREATE VIEW event_steps AS
       SELECT e.aid,e.ts,e.src,e.dst,e.rel,NULL AS flow_node
       FROM behavior_edges e WHERE NOT EXISTS (SELECT 1 FROM flows f WHERE f.aid=e.aid)
       UNION ALL
       SELECT f.aid,a.ts,l.src,r.dst,'网络通信',f.node
       FROM flows f JOIN alerts a USING(aid)
         JOIN edges l ON l.aid=f.aid AND l.dst=f.node AND l.layer='behavior'
         JOIN edges r ON r.aid=f.aid AND r.src=f.node AND r.layer='behavior';
    CREATE VIEW alert_evidence AS
       SELECT a.aid,a.event_label,a.pid_node,a.duplicate_of,
              EXISTS(SELECT 1 FROM edges e WHERE e.aid=coalesce(a.duplicate_of,a.aid)
                     AND layer='behavior') AS behavior,
              EXISTS(SELECT 1 FROM edges e WHERE e.aid=coalesce(a.duplicate_of,a.aid)
                     AND layer='context') AS context
       FROM alerts a;
    """)
    return g


def iter_events(db, *, include_inferred=False):
    """供原 Graph 使用。同一网络告警按一次通信处理，保留 aid 供回查。

    邮件登录的两个来源指向同一进程，时间相同，Graph 不允许同秒接续。
    采集器作为网络传感器标识，不用它代替通信端点。
    """
    keys = {i: kind + key for i, kind, key in db.execute('SELECT * FROM nodes')}
    sql = """SELECT e.aid,e.ts,e.src,e.dst,e.rel,a.observer
             FROM event_steps e JOIN alerts a USING(aid)"""
    for aid,ts,s,d,rel,host in db.execute(sql):
        if not include_inferred and rel == 'Web 请求（服务端推断）':
            continue
        yield Event(f'{aid}/{s}/{d}/{rel}', ts, keys[s], keys[d], rel, keys[host])


def neighborhoods(db):
    """沿用原图口径，合并双向、重复边，忽略自环。保留无边实体。"""
    kinds = dict(db.execute('SELECT id,kind FROM nodes'))
    adjacent = {i:set() for i in kinds}
    result = {}
    for layer in ('behavior','context'):
        for s,d in db.execute('SELECT DISTINCT src,dst FROM edges WHERE src!=dst AND layer=?',(layer,)):
            adjacent[s].add(d)
            adjacent[d].add(s)
        groups = defaultdict(Counter)
        for i,kind in kinds.items():
            size = len(adjacent[i])
            group = str(size) if size < 3 else '3+'
            groups[kind][group] += 1
            groups['all'][group] += 1
        result['behavior' if layer=='behavior' else 'all_layers'] = dict(groups)
    return result


def summarize(db, g):
    def scalar(q):
        return db.execute(q).fetchone()[0]

    def rows(q):
        cur = db.execute(q)
        return [dict(zip((v[0] for v in cur.description), row)) for row in cur]

    if scalar('PRAGMA integrity_check')!='ok' or db.execute('PRAGMA foreign_key_check').fetchone():
        raise ValueError('数据库校验失败')
    ip_extra = {k[0] for kind,k in g.ids if kind=='IP'} - g.dns_sources - g.flow_endpoints
    return dict(
        nodes=dict(db.execute('SELECT kind,count(*) FROM nodes GROUP BY kind')),
        total_nodes=len(g.ids),
        alerts=scalar('SELECT count(*) FROM alerts'),
        copies=scalar('SELECT count(duplicate_of) FROM alerts'),
        copy_label_differences=scalar('''SELECT count(*) FROM alerts a JOIN alerts b
                                      ON a.duplicate_of=b.aid WHERE a.event_label<>b.event_label'''),
        edges=dict(db.execute('SELECT layer,count(*) FROM edges GROUP BY layer')),
        alerts_with_edges=scalar('SELECT count(DISTINCT aid) FROM edges'),
        steps=scalar('SELECT count(*) FROM event_steps'),
        neighbors=neighborhoods(db),
        process_bridges=rows('''SELECT p.id,p.key,l.rel AS incoming,r.rel AS outgoing,
                              sum(b.ts>a.ts AND b.ts-a.ts<=1800) AS ordered_pairs_in_30min
                            FROM nodes p JOIN edges l ON l.dst=p.id JOIN edges r ON r.src=p.id
                            JOIN alerts a ON a.aid=l.aid JOIN alerts b ON b.aid=r.aid
                            WHERE p.kind='Process' AND l.layer='behavior' AND r.layer='behavior'
                            GROUP BY p.id,l.rel,r.rel'''),
        relations=rows('''SELECT e.layer,x.kind AS src,y.kind AS dst,e.rel,count(*) AS edges
                          FROM edges e JOIN nodes x ON x.id=e.src JOIN nodes y ON y.id=e.dst
                          GROUP BY e.layer,x.kind,y.kind,e.rel'''),
        labels=rows('''SELECT event_label,count(*) AS alerts,sum(behavior) AS with_behavior,
                       sum(context) AS with_context,count(pid_node) AS with_pid,
                       count(duplicate_of) AS copies FROM alert_evidence GROUP BY event_label'''),
        email=rows('''SELECT sum(n) AS records,count(*) AS processes,sum(sessions) AS sessions,
                             sum(sessions>1) AS reused,sum(users>1) AS multiple_users FROM
                      (SELECT proc,count(*) AS n,count(DISTINCT session_id) AS sessions,
                              count(DISTINCT usr) AS users FROM sessions GROUP BY proc)''')[0],
        flows=rows('''SELECT sum(n) AS records,count(*) AS tuples,sum(ids>1) AS multiple_flow_ids,
                             sum(protos>1) AS multiple_protocols FROM
                      (SELECT node,count(*) AS n,count(DISTINCT observer||':'||flow_id) AS ids,
                         count(DISTINCT protocol) AS protos FROM flows JOIN alerts USING(aid) GROUP BY node)''')[0],
        eve_or_dns_query_ips=len(g.flow_endpoints | g.dns_sources), other_ips=sorted(ip_extra),
        web_access=g.http_total,web_access_no_pid=g.no_pid_http,
        scan_errors=dict(g.triples),audit_path_records=g.audit_paths)


def main():
    from fox_entity_view import build
    DEST.mkdir(exist_ok=True,parents=True)
    with TemporaryDirectory(dir=DEST) as temp:
        work = Path(temp)
        path = work/'fox.sqlite3'
        with closing(sqlite3.connect(path)) as db:
            graph = ingest(db)
            stats = summarize(db,graph)
        (work/'summary.json').write_text(json.dumps(stats,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        build(path,work/'五类节点图.html',stats)
        for file in work.iterdir():
            file.replace(DEST/file.name)
    print(DEST,stats['nodes'],stats['edges'])


if __name__=='__main__':
    main()
