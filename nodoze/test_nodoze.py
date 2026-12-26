import json
import unittest
from pathlib import Path

from nodoze import Event, Graph, History, algorithm3, run


class TestNoDoze(unittest.TestCase):
    def setUp(self):
        self.data=json.loads(Path(__file__).with_name("demo.json").read_text(encoding="utf-8"))

    def test_hand_calculation(self):
        a,b=run(self.data)["alerts"]
        self.assertEqual([a["alert"],b["alert"]],["a2","b2"])
        self.assertEqual([round(p["AS"],4) for p in a["paths"]],[.9808,.9616,.664])
        self.assertEqual(a["graph_edges"],["a1","a2","aD","aE"])
        self.assertTrue(a["keep"])
        self.assertFalse(b["keep"])

    def test_fit_lengths(self):
        out=run(self.data)
        for n,avg in out["means"].items():
            self.assertAlmostEqual(avg*out["factors"][n],.664)
        self.assertGreater(out["factors"][1],1)
        self.assertEqual(out["factors"][3],1)

    def test_count_and_stability(self):
        events=[Event("1",0,"a","b","read"),Event("2",5,"a","b","read"),
                Event("3",86400,"a","b","read"),Event("4",9,"a","b","read","host2")]
        h=History(events,2)
        self.assertEqual(h.count["a","b","read"],3)
        self.assertEqual(h.weights["a"],(1,.5))
        self.assertEqual(h.weights["b"],(.5,1))
        self.assertTrue(h.explain(Event("5",1,"a","b","write"),{})["no_history"])

    def test_order_and_limit(self):
        g=Graph([Event("alert",5,"b","c","x"),Event("before",1,"a","b","x"),
                 Event("after",6,"c","d","x"),Event("wrong",8,"a","b","x")])
        self.assertEqual([[e.id for e in p] for p in g.paths("alert",3)],[["before","alert","after"]])
        self.assertEqual(len(list(g.paths("alert",2))),2)
        self.assertEqual(len(list(g.paths("alert",1))),1)

    def test_merge_stop(self):
        rows = [{"ids": [str(i)], "score": x} for i, x in enumerate([.98, .96, .61, .60])]
        self.assertEqual(algorithm3(rows,.05),["0","1"])
        self.assertEqual(algorithm3(rows[:1],.05),["0"])

    def test_no_leakage(self):
        self.data["test"][0]["time"]=0
        with self.assertRaises(ValueError):
            run(self.data)

if __name__=="__main__":
    unittest.main()
