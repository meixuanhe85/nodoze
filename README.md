# NoDoze 在 Fox 数据集上的复现

**在 1 月 18 日的 423,764 条可评分告警中，单步评分、路径评分和近似长度校正筛掉的是同一批 33 条。** 按异常分严格大于 0.8 才保留的规则，调查队列缩减了 0.0078%。这 33 条的事件标签均为 `-`，无法核实其中有多少是真正的误报。

[查看完整复现报告、各事件的评分覆盖情况和三条 WebShell 命令的调查路径](docs/reproduction.md)

## 实测结果

| 1 月 18 日的评分方法 | 分数为 1 | 保留 | 筛掉 |
|---|---:|---:|---:|
| 单步评分 | 423,715 | 423,731 | 33 |
| 算法一，最高路径分 | 423,719 | 423,731 | 33 |
| 算法一加算法二近似校正 | 2,022 | 423,731 | 33 |

- 校正前，419,894 条可评分且带事件名的告警全部得到 1 分。校正后仍然同分，约为 0.998444。另有 18 条带事件名的告警没能构成行为边，未计入筛除数。
- 算法三为每条 WebShell 命令合并了四条路径，留下中心命令和四个 TLS 前驱。三条命令都没有后继。
- 1 月 19 日沿用相同参数，4,614 条可评分告警中，单步评分筛掉 23 条，路径评分和近似校正均筛掉 22 条。

## 为什么只筛掉 33 条

1 月 18 日，417,902 条 Web 请求被记成同一种 IP 间的关系。由于将进程稳定性公式套用于 IP，这些请求单步得分全部为 1。再按共享 IP 和时间顺序连边、取最高路径分，任何一条候选路径里出现历史未见的关系，就足以使中心告警获得满分。

[对照脚本](nodoze/fox_score_audit.py)固定主实验的历史频率、候选路径和 0.8 阈值，只将 IP 的 IN、OUT 设为 1。单步满分数从 423,715 降到 5,206，取最高路径分后又达到 423,593。这个对照用于定位原因，没有改变主实验。Fox 缺少完整的进程因果记录和人工核验的误报集，队列缩减比例不能直接与论文的误报筛除比例比较。

## 如何复跑

使用 Python 3.10 或更高版本，只需要标准库。将 Fox 的 `fox_wazuh.json`、`fox_aminer.json` 和 `fox_alerts.txt` 放到 `nodoze/数据集_new/`。在仓库根目录依次运行以下命令。

```bash
python3 -B nodoze/fox_entities.py
python3 -B nodoze/fox_experiment.py
python3 -B nodoze/fox_score_audit.py
```

[建图程序](nodoze/fox_entities.py)提取五类实体。[实验脚本](nodoze/fox_experiment.py)用 2022 年 1 月 15、16 日建立历史库，用 17 日做长度校正对照，分别对 18 日和 19 日评分。日期按 UTC 切分，只在评分完成后用 `event_label` 核对结果。

结果保存在 `output/fox/entities/`。

| 文件 | 内容 |
|---|---|
| `experiment.json` | `with_web` 为主实验，`without_web` 为去掉推断的 Web 关系后的对照，`day19` 为次日复测 |
| `score_audit.json` | 两天的满分原因、只取消 IP 权重的对照和事件标签统计 |
| `excluded_2022-01-18.csv` | 主实验中路径评分筛掉的 33 条记录，附三种分数 |
| `excluded_2022-01-19.csv` | 次日路径评分筛掉的 22 条记录，附三种分数 |

## 对照代码读算法

| 入口 | 计算方法 |
|---|---|
| [History](nodoze/nodoze.py#L22) | 按历史窗口统计关系出现次数，计算节点的入向和出向稳定性 |
| [Graph.paths](nodoze/nodoze.py#L101) 和 [algorithm1](nodoze/nodoze.py#L138) | 向前、向后搜索经过告警的路径，沿路径连乘常规分，再用 1 减去乘积 |
| [algorithm2](nodoze/nodoze.py#L154) | 用参考样本估计各长度均分，再按基准均分与当前均分之比缩放异常分 |
| [algorithm3](nodoze/nodoze.py#L175) | 按分数降序选择路径，遇到第一个超过 0.05 的相邻分差就停止，合并选中的边 |
| [analyze](nodoze/fox_experiment.py#L57) | 对同一条告警取最高分，比较单步、路径和校正结果 |

[NoDoze 原论文（NDSS 2019）](https://www.ndss-symposium.org/wp-content/uploads/2019/02/ndss2019_03B-1-3_UlHassan_paper.pdf#page=8)没有展开算法二的 `GetDecayFromBaseline`。式（6）将因子放在常规分中，本项目直接缩放异常分，上限为 1。两种写法不等价。Fox 缺少已核验的误报集，因此将未校正的路径分作为主结果，近似校正只作对照。

运行 `python3 -B -m unittest discover -s nodoze -p 'test_fox*.py' -v` 可检查建图和实验逻辑。原始日志、数据库、交互图和逐条明细均保留在本地。
