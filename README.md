# NoDoze 告警降噪算法复现

这个项目用 Python 复现 [NoDoze（NDSS 2019）](https://www.ndss-symposium.org/wp-content/uploads/2019/02/ndss2019_03B-1-3_UlHassan_paper.pdf#page=7) 第六节的三个算法。重点是看一条告警怎样获得路径分、怎样校正长度偏差、最后为什么留下这些边。长度校正采用近似实现。

**[阅读算法推导和完整实验结果](docs/reproduction.md)**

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

## Fox 数据集实验

2022 年 1 月 18 日，423,764 条独立告警有行为边并能评分。下表对同一批告警使用严格大于 0.8 的判定规则。

| 方法 | 分数为 1 | 保留 | 筛掉 |
|---|---:|---:|---:|
| 单步评分 | 423,715 | 423,731 | 33 |
| 最高路径分 | 423,719 | 423,731 | 33 |
| 长度校正对照 | 2,022 | 423,731 | 33 |

三组保留名单完全一致。校正后 419,894 条有事件名的可评分告警仍然同分。数据缺少已核验的误报集合，不能把筛掉的 33 条全部视为误报。这里仅用 17 日的可评分行为做近似校正对照。

### 仅在已有数据时运行

将本地 Fox 的 `fox_wazuh.json`、`fox_aminer.json`、`fox_alerts.txt` 放到 `nodoze/数据集_new/`。图的边来自告警内容。程序只把 `event_label` 用于事后核对，未标明事件的记录单列。脚本针对这组数据的字段、顺序和日期设计。

```bash
python3 -B nodoze/fox_entities.py
python3 -B nodoze/fox_experiment.py
python3 -B -m unittest discover -s nodoze -v
```

- [五类实体建图](nodoze/fox_entities.py)生成 SQLite 数据库、节点统计和可在本机打开的交互图。网络四元组的两段边在评分时算一次。
- [连通性统计](nodoze/fox_connectivity.py)区分仅行为边和含上下文两种图。连通性与按时间接续分别计算。
- [实验入口](nodoze/fox_experiment.py)生成 `output/fox/entities/experiment.json`。查看 `with_web.summary`、`with_web.named_score_counts` 和 `without_web.summary` 可以复核结果。
- 全部 16 项测试包含 3 项依赖本地建图结果的检查。没有数据时自动跳过这 3 项。原始日志、数据库和图可能含有敏感信息，请勿提交。
