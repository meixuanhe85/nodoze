"""五类实体的单元测试和只读输出检查。先运行 fox_entities.py 可覆盖全量检查。"""
import json
import sqlite3
import unittest
from collections import Counter

from fox_entities import Builder, DEST, SCHEMA, flow_fields, iter_events, neighborhoods
from nodoze import Graph


class EntityRules(unittest.TestCase):
    def test_flow_direction_and_missing_ports(self):
        a, b = '192.0.2.1', '192.0.2.2'
        d = dict(src_ip=a, dest_ip=b, src_port='42041', dest_port=443)
        self.assertEqual(flow_fields(d), (a,42041,b,443))
        self.assertNotEqual(flow_fields(d), flow_fields(dict(src_ip=b,dest_ip=a,src_port=443,dest_port=42041)))
        self.assertIsNone(flow_fields(dict(d,dest_port=65536)))
        del d['src_port']
        self.assertIsNone(flow_fields(d))

    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.executescript(SCHEMA)
        self.g = Builder(self.db)

    def add(self,i,host,loc,raw,label):
        z = {'@timestamp':'1970-01-01T00:00:05Z','agent':{'ip':host},
             'rule':{'description':'test'},'location':loc,'full_log':raw}
        row = dict(ip=host,name='Wazuh: test',time='5',short='test',event_label=label)
        self.g.record(i,'wazuh',i,z,row)

    def test_session_identity_and_labels(self):
        raw = 'imap-login: Login: user=<someone>, rip=192.0.2.1, mpid=71, session=<one>'
        for i,(host,log) in enumerate([('192.0.2.2',raw),('192.0.2.2',raw),
                                      ('192.0.2.2',raw.replace('one>', 'two>')),
                                      ('192.0.2.3',raw)],1):
            self.add(i,host,'/var/log/mail.log',log,'-' if i==1 else 'x')
        self.assertEqual(self.db.execute('SELECT count(DISTINCT proc),count(DISTINCT session_id) FROM sessions').fetchone(),(2,3))
        self.assertEqual(self.db.execute('SELECT duplicate_of,event_label FROM alerts WHERE aid=2').fetchone(),(1,'x'))
        self.assertEqual(self.db.execute('SELECT count(*) FROM edges').fetchone(),(6,))

    def test_context_and_access(self):
        self.add(1,'192.0.2.2','/var/log/audit/audit.log',
                 'type=USER_START msg=audit(5.0:31) pid=71 exe="/bin/su"', 'x')
        self.add(2,'192.0.2.2','/var/log/apache2/access.log',
                 '192.0.2.1 GET /?pid=777 HTTP/1.1','-')
        self.assertEqual(self.db.execute('SELECT layer,rel FROM edges WHERE aid=1').fetchone(),('context','可执行映像'))
        self.assertEqual(self.db.execute('SELECT pid_node FROM alerts WHERE aid=2').fetchone(),(None,))
        self.assertEqual(neighborhoods(self.db)['behavior']['File']['0'],1)
        self.assertEqual(neighborhoods(self.db)['all_layers']['File']['1'],1)


@unittest.skipUnless((DEST/'fox.sqlite3').is_file(), '先运行 fox_entities.py')
class FoxResult(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db=sqlite3.connect((DEST/'fox.sqlite3').resolve().as_uri()+'?mode=ro',uri=True)
        cls.addClassCleanup(cls.db.close)
        cls.stats=json.loads((DEST/'summary.json').read_text(encoding='utf-8'))

    def test_counts_and_edges(self):
        self.assertEqual(self.stats['alerts'],473104)
        self.assertEqual(self.stats['nodes'],dict(Process=9286,Netflow=5595,User=15,File=20,IP=919))
        self.assertEqual(self.stats['neighbors']['all_layers']['all'],{'0':31,'1':82,'2':14999,'3+':723})
        self.assertEqual(self.stats['scan_errors']['tuple_present'],0)
        self.assertEqual(len(self.stats['process_bridges']),2)
        self.assertEqual(self.db.execute('SELECT count(*) FROM edges JOIN alerts USING(aid) WHERE duplicate_of IS NOT NULL').fetchone(),(0,))
        self.assertEqual(self.db.execute('SELECT count(*),count(DISTINCT aid) FROM event_steps WHERE flow_node IS NOT NULL').fetchone(),(11084,11084))

    def test_graph_adapter(self):
        events = list(iter_events(self.db))
        graph = Graph(events,max_span=1800)
        rels = Counter(e.rel for e in graph.edges.values())
        self.assertEqual(rels['网络通信'],11084)
        self.assertFalse(set(rels) & {'发送到流','流指向目标','父进程关系','可执行映像','Web 请求（服务端推断）'})
        self.assertEqual(len(events),self.stats['steps']-418183)

    def test_example(self):
        self.assertEqual(self.db.execute("""SELECT count(*),count(pid_node),count(DISTINCT pid_node)
                            FROM alerts WHERE event_label='attacker_change_user'""").fetchone(),(10,9,1))
        self.assertEqual(self.db.execute("""SELECT count(*),count(pid_node),sum(behavior) FROM alert_evidence
                            WHERE event_label='escalated_sudo_command'""").fetchone(),(7,0,0))
        html = (DEST/'五类节点图.html').read_text(encoding='utf-8')
        data = json.loads(html.split('id="fox">',1)[1].split('</script>',1)[0])
        self.assertEqual(len(data['nodes']), self.stats['total_nodes'])
        self.assertEqual(sum(e[4] for e in data['edges']),sum(self.stats['edges'].values()))
        self.assertEqual(data['facts']['bridges'],2)
        self.assertTrue(all(v[0].startswith('用户 ') for _,kind,v in data['nodes'] if kind=='User'))


if __name__ == '__main__':
    unittest.main()
