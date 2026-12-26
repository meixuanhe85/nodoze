"""Export a self-contained, one-hop browser for the Fox entity database."""
from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3


def build(db_path: Path, html_path: Path, stats=None):
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        users = {}
        nodes = []
        for i, kind, key in db.execute("SELECT id,kind,key FROM nodes ORDER BY id"):
            if kind == "User":
                value = [f"用户 {len(users)+1:03d}"]
                users[str(json.loads(key)[0])] = value[0]
            else:
                value = json.loads(key)
            nodes.append([i, kind, value])
        for _, kind, value in nodes:
            if kind == "File":
                value[0] = re.sub(r"(/(?:home|Users|mail)/)[^/]+", r"\1…", value[0])
                for name, alias in users.items():
                    if name:
                        value[0] = value[0].replace(name, alias)

        relations = {}
        edges = []
        # Keep event multiplicity without copying individual log messages.
        for src, dst, rel, layer, count, alerts in db.execute("""
            SELECT src,dst,rel,layer,count(*),count(DISTINCT aid)
            FROM edges GROUP BY src,dst,rel,layer
        """):
            rid = relations.setdefault(rel, len(relations))
            edges.append([src, dst, rid, int(layer == 'context'), count, alerts])
        total = db.execute("SELECT count(DISTINCT aid) FROM edges").fetchone()[0]
        actions, records = {}, {}
        columns = {row[1] for row in db.execute("PRAGMA table_info(alerts)")}
        if {"pid_node", "action", "detail", "duplicate_of"} <= columns:
            for pid, aid, ts, action, label, detail, dup in db.execute("""
                SELECT pid_node,aid,ts,action,event_label,detail,duplicate_of
                FROM alerts WHERE pid_node IS NOT NULL ORDER BY pid_node,ts,aid
            """):
                # Detail can also be a command. Export only a validated audit serial.
                serial = re.fullmatch(r"[0-9]+(?:\.[0-9]+)?:([0-9]+)", detail or "")
                code = actions.setdefault(action, len(actions))
                records.setdefault(pid, []).append([
                    aid, ts, code, label, int(serial[1]) if serial else None, dup
                ])

    facts = {}
    if stats:
        dist = stats['neighbors']['all_layers']['all']
        facts = dict(low=dist.get('1',0)+dist.get('2',0),
                     bridges=len({r['id'] for r in stats['process_bridges']}),
                     mail=stats['email']['processes'])
    payload = json.dumps(dict(nodes=nodes, edges=edges, rels=list(relations), total=total, facts=facts,
                              actions=list(actions), records=records),
                         ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    template = Path(__file__).with_suffix(".html.in").read_text(encoding="utf-8")
    html_path.write_text(template.replace("__FOX_DATA__", payload.replace("<", "\\u003c")),
                         encoding="utf-8")
