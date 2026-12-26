"""Fox 五类实体的静态连通性。只查询 SQLite 中的 nodes 和 edges。"""
from collections import Counter


def _finish_order(outgoing):
    """迭代 DFS 的退出顺序，避免递归深度受长链限制。"""
    seen = set()
    order = []
    for root in outgoing:
        if root in seen:
            continue
        seen.add(root)
        stack = [(root, iter(outgoing[root]))]
        while stack:
            node, children = stack[-1]
            for child in children:
                if child not in seen:
                    seen.add(child)
                    stack.append((child, iter(outgoing[child])))
                    break
            else:
                stack.pop()
                order.append(node)
    return reversed(order)


def _components(order, adjacency, kinds):
    """按给定顺序遍历未访问节点。最大分量并列时取最小节点编号较小的分量。"""
    seen = set()
    count = 0
    largest = []
    for root in order:
        if root in seen:
            continue
        count += 1
        seen.add(root)
        part = [root]
        for node in part:
            for child in adjacency[node]:
                if child not in seen:
                    seen.add(child)
                    part.append(child)
        if len(part) > len(largest) or (len(part) == len(largest) and min(part) < min(largest)):
            largest = part
    types = Counter(kinds[node] for node in largest)
    return count, len(largest), dict(sorted(types.items()))


def _summary(kinds, incoming, outgoing):
    neighbors = {node: incoming[node] | outgoing[node] for node in kinds}
    degree = Counter(map(len, neighbors.values()))
    weak, w_size, w_types = _components(kinds, neighbors, kinds)
    # Kosaraju 第二遍在反向图上按原图的退出时间降序搜索。
    strong, s_size, s_types = _components(_finish_order(outgoing), incoming, kinds)
    return dict(
        nodes=len(kinds),
        weak_components=weak, largest_weak=w_size, largest_weak_types=w_types,
        strong_components=strong, largest_strong=s_size, largest_strong_types=s_types,
        isolates=degree[0], degree_one=degree[1], degree_two=degree[2],
        degree_one_or_two=degree[1] + degree[2],
        process_in_out=sum(1 for i, kind in kinds.items()
                           if kind == "Process" and incoming[i] and outgoing[i]),
    )


def connectivity(db) -> dict:
    """返回 all（行为与上下文）和 behavior（仅行为）两份静态统计。

    两图保留所有节点，去自环、合并平行边。忽略方向统计弱连通和不同邻居数，
    零邻居计为孤点，孤点各自构成一个弱分量和一个强分量。强连通要求有向互达。
    process_in_out 统计同时有入边和出边的不同进程，允许来自和指向同一邻居。
    不限制时间或告警编号，不把连通性解释为事件的因果接续。调用方管理连接。
    """
    kinds = dict(db.execute("SELECT id,kind FROM nodes"))
    incoming = {i: set() for i in kinds}
    outgoing = {i: set() for i in kinds}
    result = {}
    for layer, name in (("behavior", "behavior"), ("context", "all")):
        for src, dst in db.execute(
            "SELECT DISTINCT src,dst FROM edges WHERE layer=? AND src<>dst", (layer,)
        ):
            outgoing[src].add(dst)
            incoming[dst].add(src)
        result[name] = _summary(kinds, incoming, outgoing)
    return result
