"""核对同秒同向步骤压缩、原始评分和合并口径。用合成数据，不读取日志。"""
import unittest
import random
from fox_connectivity import connectivity
from fox_experiment import GAP, SPAN, LIMIT, analyze, collapse, stats
from nodoze import Event, Graph, History, algorithm1, algorithm3
import sqlite3


class ExperimentTests(unittest.TestCase):
    def test_parallel_paths_match_full_enumeration(self):
        rng=random.Random(735)
        history=History([Event(str(i),86400*d,a,b,'r')
                         for i,(a,b,d) in enumerate([('A','B',0),('A','C',0),('B','C',0),
                                                      ('B','D',1),('B','C',1),('C','D',0)])],3)
        for _ in range(15):
            events=[]
            for i in range(10):
                t,s,d=rng.randint(0,6),rng.choice('ABC'),rng.choice('BCD')
                for j in range(1+i%2):
                    events.append(Event(str(len(events)),t,s,d,'r'))
            full=Graph(events,SPAN)
            factors={1:1,2:.9,3:.72}
            scored,_,_=analyze(*collapse(events),history,factors)
            for e in events:
                paths=algorithm1(full,e.id,LIMIT,history)
                result=scored[int(e.id)]
                for mode,coeff in [('raw',{}),('proxy',factors)]:
                    for p in paths:
                        p['score']=min(1.,p['AS']*coeff.get(len(p['ids']),1.))
                    self.assertAlmostEqual(result[mode],max(p['score'] for p in paths))
                    self.assertEqual(result[mode+'_steps'],len(algorithm3(paths,GAP)))

    def test_one_alert_two_same_second_steps(self):
        events=[Event('1/s',0,'A','P','r'),Event('1/u',0,'B','P','r'),
                Event('2/s',1800,'P','C','r'),Event('3/s',3601,'C','D','r')]
        scores,_,_=analyze(*collapse(events),History([],1),{})
        self.assertEqual(stats(scores.values())['scored'],3)
        self.assertEqual(stats(scores.values())['linked'],2)
        self.assertFalse(scores[1]['prev'])
        self.assertFalse(scores[3]['prev'])

    def test_threshold_is_strict(self):
        row=dict(single=.8,raw=.8,proxy=.8,prev=False,post=False,triple=False,
                 raw_trimmed=False,proxy_trimmed=False)
        out=stats([row,dict(row,raw=.80001)])
        self.assertEqual(out['raw_kept'],1)
        self.assertEqual(out['single_kept'],0)
        self.assertEqual(out['proxy_flip'],1)

    def test_component_layers(self):
        db=sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        db.executescript("""CREATE TABLE nodes(id,kind);
          INSERT INTO nodes VALUES (1,'IP'),(2,'Process'),(3,'File'),(4,'IP');
          CREATE TABLE edges(src,dst,layer);
          INSERT INTO edges VALUES (1,2,'behavior'),(2,1,'behavior'),(2,3,'context'),(4,4,'behavior');""")
        ans=connectivity(db)
        self.assertEqual(ans['all']['largest_weak'],3)
        self.assertEqual(ans['all']['largest_strong'],2)
        self.assertEqual(ans['behavior']['isolates'],2)
        self.assertEqual(ans['behavior']['process_in_out'],1)


if __name__=='__main__':
    unittest.main()
