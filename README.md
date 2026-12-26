# NoDoze 告警降噪算法复现

这个项目用 Python 复现 [NoDoze（NDSS 2019）](https://www.ndss-symposium.org/wp-content/uploads/2019/02/ndss2019_03B-1-3_UlHassan_paper.pdf#page=7) 第六节的三个算法。重点是看一条告警怎样获得路径分、怎样校正长度偏差、最后为什么留下这些边。长度校正采用近似实现。

## 先跑一个能手算的例子

在仓库根目录运行。需要 Python 3.10 或更新版本，只使用标准库。

```bash
python3 -B nodoze/nodoze.py --verbose
python3 -B nodoze/nodoze.py --baseline 2 --verbose
python3 -B -m unittest discover -s nodoze -p 'test_nodoze.py' -v
```

输入是 [模拟事件](nodoze/demo.json)。默认以 3 条边为基准，a2 的最高分为 0.9808，保留。b2 的最高分为 0.6640，过滤。改为 2 条边后，两者分别为 0.8124 和 0.5500。这里的 0.8 是演示阈值。完整输出写入本地的 `nodoze/demo.result.json` 和 `nodoze/demo.baseline2.result.json`。

## 对照代码读算法

| 入口 | 做什么 |
|---|---|
| [History](nodoze/nodoze.py#L22) | 按历史窗口统计关系出现次数，计算节点的入向和出向稳定性 |
| [Graph.paths](nodoze/nodoze.py#L101) 和 [algorithm1](nodoze/nodoze.py#L138) | 向前、向后搜索经过告警的路径，沿路径连乘常规分，再用 1 减去乘积 |
| [algorithm2](nodoze/nodoze.py#L154) | 用校准样本估计各长度均分，再按基准均分与当前均分之比缩放异常分 |
| [algorithm3](nodoze/nodoze.py#L175) | 按分数降序选择路径，遇到第一个超过 0.05 的相邻分差就停止，合并选中的边 |
| [run](nodoze/nodoze.py#L188) | 取最高校正分给告警排序，严格高于判定阈值才保留 |

论文算法二没有展开 `GetDecayFromBaseline`，式（6）把因子放在常规分中。本项目直接缩放异常分，上限为 1。两种写法不等价。模拟样例用于检验计算过程，不能据此推断实际误报过滤率。
