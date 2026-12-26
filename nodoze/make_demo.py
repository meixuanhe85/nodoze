"""生成可重复的教学数据。第 0 至 19 天是历史，第 20 天校准，第 21 天测试。"""
import json
from pathlib import Path


def event(name, time, s, d):
    return {"id": name, "time": time, "src": s, "dst": d, "rel": "start"}

def chain(prefix,day,targets):
    t=day*86400
    return [event(prefix+"1",t,"A","B"),event(prefix+"2",t+1,"B","C")]+[
        event(prefix+x,t+2+i,"C",x) for i,x in enumerate(targets)]

history=[]
for i in range(20):
    for s,d in [("A","B" if i<16 else "X"),("B","C" if i<15 else "X"),
                ("C",("D"+"E"*2+"F"*14+"X"*3)[i])]:
        history.append(event(s+str(i),i*86400,s,d))
data = {
    "config": {"days": 20, "max_length": 3, "baseline": 3, "gap": 0.05, "decision": 0.8},
    "weights": {
        "A": [1, 1], "B": [0.8, 1], "C": [1, 1],
        "D": [1, 0.8], "E": [1, 0.8], "F": [1, 1],
    },
    "history": history,
    "calibration": chain("cal", 20, "F"),
    "false_alerts": ["cal2"],
    "test": chain("a", 21, "DEF") + [
        event("b1", 21 * 86400 + 10, "A", "B2"),
        event("b2", 21 * 86400 + 11, "B2", "C2"),
        event("bF", 21 * 86400 + 12, "C2", "F"),
    ],
    "aliases": {"B2": "B", "C2": "C"},
    "alerts": ["b2", "a2"],
}
Path(__file__).with_name("demo.json").write_text(json.dumps(data,indent=2),encoding="utf-8")
