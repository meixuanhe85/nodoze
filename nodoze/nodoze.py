"""NoDoze 第六章的教学复现。只使用 Python 3.10+ 标准库。"""
import argparse
import json
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from math import prod
from pathlib import Path
from statistics import fmean


@dataclass(frozen=True)
class Event:
    id: str
    time: int  # 整数秒。演示数据从第 0 天开始。
    src: str   # 信息流起点，包含主机和实例身份的唯一 ID
    dst: str
    rel: str
    host: str = "host1"


class History:
    """只在历史阶段拟合。图搜索用原始 ID，查历史时用归一化后的名称。"""

    def __init__(self, events: Iterable[Event], days: int, aliases: dict[str, str] | None = None,
                 *, window_seconds: int = 86400):
        if days < 1 or window_seconds < 1:
            raise ValueError("历史窗口数与窗口时长必须为正")
        self.aliases = aliases or {}
        self.days = days
        self.count: Counter[tuple[str, str, str]] = Counter()
        self.total: Counter[tuple[str, str]] = Counter()
        seen = set()
        first: dict[str, int] = {}
        incoming: defaultdict[str, set[int]] = defaultdict(set)
        outgoing: defaultdict[str, set[int]] = defaultdict(set)
        for e in sorted(events, key=lambda x: x.time):
            day = e.time // window_seconds
            if not 0 <= day < days:
                raise ValueError("历史数据超出指定时间段")
            s, d, r = self.key(e)
            first.setdefault(s, day)
            first.setdefault(d, day)
            # 式（7）（8）：同一主机、同一历史窗口、同一具体关系仅计一次。
            record = (day, e.host, s, d, r)
            if record in seen:
                continue
            seen.add(record)
            # 式（4）（5）：只有首次出现的关系才算“新增”。
            if not self.count[s, d, r]:
                incoming[d].add(day)
                outgoing[s].add(day)
            self.count[s, d, r] += 1
            self.total[s, r] += 1
        self.weights = {}
        for node, start in first.items():
            n = days - start
            self.weights[node] = ((n-len(incoming[node]))/n, (n-len(outgoing[node]))/n)

    def key(self, e: Event):
        return self.aliases.get(e.src, e.src), self.aliases.get(e.dst, e.dst), e.rel

    def explain(self, e: Event, overrides):
        # 式（1）：固定源和操作，计算指定目标占比。
        s, d, r = self.key(e)
        num, den = self.count[s, d, r], self.total[s, r]
        m = num / den if den else 0.0
        def weight(node):
            pair = overrides.get(node, self.weights.get(node, (0.5, 0.5)))
            if len(pair) != 2 or not all(0 <= x <= 1 for x in pair):
                raise ValueError("权重应为 [IN, OUT]，每项在 0 到 1 之间")
            return pair
        a, b = weight(s)[0], weight(d)[1]
        return {
            "event": e.id,
            "count": num,
            "total": den,
            "M": m,
            "IN": a,
            "OUT": b,
            "regularity": a * m * b,
            "no_history": not den,
        }


class Graph:
    def __init__(self, events: Iterable[Event], max_span: int | None = None):
        if max_span is not None and max_span <= 0:
            raise ValueError("路径时间跨度上限必须为正")
        self.max_span = max_span
        self.edges: dict[str, Event] = {}
        self.ins: defaultdict[str, list[Event]] = defaultdict(list)
        self.outs: defaultdict[str, list[Event]] = defaultdict(list)
        for e in sorted(events, key=lambda x: (x.time, x.id)):
            if e.id in self.edges:
                raise ValueError(f"事件编号重复 {e.id}")
            self.edges[e.id] = e
            self.ins[e.dst].append(e)
            self.outs[e.src].append(e)

    def paths(self, alert, limit):
        """算法 1 第 1 至 6 行。两侧限深 DFS，按总边数截断，保留可达的完整路径。"""
        if limit < 1:
            raise ValueError("长度上限至少为 1")
        center = self.edges[alert]

        def forward(path):
            tail = path[-1]
            extended = False
            if len(path) < limit:
                for edge in self.outs[tail.dst]:
                    if edge.time > tail.time and (
                        self.max_span is None or edge.time - path[0].time <= self.max_span
                    ):
                        extended = True
                        yield from forward(path + (edge,))
            if not extended:
                yield path

        def backward(path):
            head = path[0]
            previous = [e for e in self.ins[head.src] if e.time < head.time and (
                self.max_span is None or path[-1].time - e.time <= self.max_span
            )]
            # 每种上游长度都留机会拼接下游，避免一边耗尽全部长度。
            for full in forward(path):
                if len(full) == limit or not previous or (
                    self.max_span is not None and
                    all(full[-1].time - e.time > self.max_span for e in previous)
                ):
                    yield full
            if len(path) < limit:
                for edge in previous:
                    yield from backward((edge,) + path)
        yield from backward((center,))


def algorithm1(graph, alert, limit, history, weights=None):
    """算法 1 第 7 至 12 行。逐边解释，再按式（2）（3）计算路径分。"""
    rows = []
    for path in graph.paths(alert, limit):
        parts = [history.explain(e, weights or {}) for e in path]
        rs = prod(item["regularity"] for item in parts)
        rows.append({
            "ids": [e.id for e in path],
            "nodes": [path[0].src] + [e.dst for e in path],
            "details": parts,
            "RS": rs,
            "AS": 1 - rs,
        })
    return rows


def algorithm2(graph, false_alerts, limit, baseline, history, weights=None, *, sample_log=None):
    """算法 2。对已核验误报重复调用算法 1，按实际长度归组，重复路径只统计一次。"""
    groups = defaultdict(list)
    for alert in false_alerts:
        seen = set()
        for depth in range(1, limit+1):
            for row in algorithm1(graph, alert, depth, history, weights):
                key = tuple(row["ids"])
                if key not in seen:
                    groups[len(key)].append(row["AS"])
                    if sample_log is not None:
                        sample_log.append((alert, key, row["AS"]))
                    seen.add(key)
    means = {n: fmean(values) for n, values in groups.items()}
    if not means.get(baseline):
        raise ValueError("基准长度缺少误报样本或均分为零，无法校正")
    # 自选近似，非论文式（6）的唯一实现：直接缩放异常分，零均值不调整。
    factors = {n: means[baseline]/avg if avg else 1.0 for n, avg in means.items()}
    return means, factors


def algorithm3(rows, gap):
    """算法 3 按正文解释：保留第一条，首次相邻分差超过阈值就停。"""
    if not rows or not 0 <= gap <= 1:
        raise ValueError("必须有路径且合并阈值在 0 到 1 之间")
    ordered = sorted(rows, key=lambda row: row["score"], reverse=True)
    kept = [ordered[0]]
    for row in ordered[1:]:
        if kept[-1]["score"] - row["score"] > gap + 1e-12:
            break
        kept.append(row)
    return sorted({edge for row in kept for edge in row["ids"]})


def run(data):
    cfg = data["config"]
    days, limit = cfg["days"], cfg["max_length"]
    weights = data.get("weights", {})
    history = History([Event(**e) for e in data["history"]], days, data.get("aliases"))
    calibration = Graph((Event(**e) for e in data["calibration"]), cfg.get("max_span"))
    test = Graph((Event(**e) for e in data["test"]), cfg.get("max_span"))
    if min(e.time for e in calibration.edges.values()) < days*86400 or (
        max(e.time for e in calibration.edges.values()) >= min(e.time for e in test.edges.values())
    ):
        raise ValueError("历史、校准和测试数据必须按时间严格分开")
    means, factors = algorithm2(calibration, data["false_alerts"], limit,
                                cfg["baseline"], history, weights)
    alerts = []
    for alert in data["alerts"]:
        rows = algorithm1(test, alert, limit, history, weights)
        for row in rows:
            length = len(row["ids"])
            row["factor"] = factors.get(length, 1.0)
            row["calibrated"] = length in factors and means[length] > 0
            row["score"] = min(1.0, row["AS"] * row["factor"])
        rows.sort(key=lambda row: row["score"], reverse=True)
        # 自选汇总方法：用最高路径分代表告警分。合并阈值与判定阈值各自独立。
        score = rows[0]["score"]
        alerts.append({
            "alert": alert,
            "score": score,
            "keep": score > cfg["decision"],
            "graph_edges": algorithm3(rows, cfg["gap"]),
            "paths": rows,
        })
    return {
        "means": means,
        "factors": factors,
        "alerts": sorted(alerts, key=lambda row: row["score"], reverse=True),
    }


def print_details(result):
    print("\n长度校正（算法 2）")
    for n, avg in sorted(result["means"].items()):
        print(f"  {n} 条边  平均异常分 {avg:.4f}  校正系数 {result['factors'][n]:.4f}")
    for item in result["alerts"]:
        print(f"\n告警 {item['alert']} 的路径（原始分 → 校正后得分）")
        for path in item["paths"]:
            print(f"  {path['AS']:.4f} → {path['score']:.4f}  {' → '.join(path['nodes'])}")
        print("  精简图保留事件  " + "、".join(item["graph_edges"]))


def main():
    parser = argparse.ArgumentParser(description="按异常得分筛选告警，并将计算明细写入 JSON 文件。")
    parser.add_argument("input", metavar="输入文件", nargs="?", type=Path,
                        default=Path(__file__).with_name("demo.json"))
    parser.add_argument("output", metavar="结果文件", nargs="?", type=Path)
    parser.add_argument("--baseline", metavar="边数", type=int, help="指定本次长度校正的基准边数")
    parser.add_argument("--verbose", action="store_true", help="显示长度校正、路径得分和精简图事件")
    args = parser.parse_args()

    data = json.loads(args.input.read_text(encoding="utf-8"))
    suffix = ".result.json"
    if args.baseline is not None:
        if not 1 <= args.baseline <= data["config"]["max_length"]:
            parser.error("--baseline 必须在 1 和输入文件的 max_length 之间")
        data["config"]["baseline"] = args.baseline
        suffix = f".baseline{args.baseline}.result.json"
    output = args.output or args.input.with_suffix(suffix)
    if output.resolve() == args.input.resolve():
        raise ValueError("结果文件不能与输入文件相同")
    result = run(data)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    alerts = result["alerts"]
    kept = sum(item["keep"] for item in alerts)
    print(f"共 {len(alerts)} 条告警，保留 {kept} 条，过滤 {len(alerts) - kept} 条")
    print(f"得分高于 {data['config']['decision']} 时保留\n")
    print(f"算法 2 以 {data['config']['baseline']} 条边为基准，以下为各告警校正后得分最高的路径")
    for item in alerts:
        decision = "保留" if item["keep"] else "过滤"
        path = item["paths"][0]
        correction = f"× {path['factor']:.4f}" if path["calibrated"] else "（缺少有效校准数据）"
        print(f"  {decision}  {item['alert']}  {len(path['ids'])} 条边  "
              f"原始分 {path['AS']:.4f} {correction} → {item['score']:.4f}")
    if args.verbose:
        print_details(result)
    display_path = output.relative_to(Path.cwd()) if output.is_relative_to(Path.cwd()) else output
    print(f"\n明细文件  {display_path}")


if __name__ == "__main__":
    main()
