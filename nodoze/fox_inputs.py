"""从两种 Fox 检测器日志读取时间、主机、告警名和网络端点。"""
import re
from datetime import datetime
from functools import lru_cache
from ipaddress import IPv4Address
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "数据集_new"
OUT = ROOT.parent / "output" / "fox"
FAST = re.compile(r"^\S+\s+\[\*\*\] \[(\d+):(\d+):(\d+)\] (.*?) \[\*\*\].*?"
                  r"\{(\w+)\} ([\d.]+):(\d+) -> ([\d.]+):(\d+)$")


@lru_cache(None)
def v4(ip):
    try:
        return str(IPv4Address(ip))
    except ValueError:
        return None


def apache(location):
    return location.startswith("/var/log/apache2/") and "access" in location


def extract(z, source):
    """先按来源解释端点。采集 IP 仅在 Apache access 上用作服务端代理。"""
    if source == "wazuh":
        t = int(datetime.fromisoformat(z["@timestamp"].replace("Z", "+00:00")).timestamp())
        agent = z["agent"]["ip"]
        name = z["rule"]["description"]
        if not name.startswith("Suricata:"):
            name = "Wazuh: " + name
        loc, data = z["location"], z.get("data", {})
        s = v4(data.get("src_ip") or data.get("srcip"))
        d = v4(data.get("dest_ip") or data.get("dstip"))
        if s and d:
            kind = "eve" if loc.endswith("/eve.json") else "direct_other"
        elif s and apache(loc):
            d, kind = v4(agent), "apache_wazuh"
        else:
            kind = "fast" if loc.endswith("/fast.log") else "other_wazuh"
    else:
        data = z["LogData"]
        t = int(data["DetectionTimestamp"][0])
        agent = z["AMiner"]["ID"]
        name = z["AnalysisComponent"]["AnalysisComponentName"]
        loc = data["LogResources"][0]
        s = v4(data["RawLogData"][0].split()[0]) if apache(loc) else None
        d = v4(agent) if s else None
        kind = "apache_aminer" if s else "other_aminer"
    return (t, agent, name), (s, d), kind, loc
