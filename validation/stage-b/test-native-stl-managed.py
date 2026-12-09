#!/usr/bin/env python3
"""Pure fixture-plan/selection checks: no guest or native effects."""
import importlib.util
import ipaddress
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location('managed_stl',Path(__file__).with_name('native-stl-managed.py'))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class PairPlanTests(unittest.TestCase):
    def setUp(self):
        self.ips={'ip_a':'192.0.2.1','ip_b':'192.0.2.2'}
        self.ports={s:{'host':list(range(n,n+6)),'wg':list(range(n+6,n+11))}
                    for s,n in (('a',40000),('b',41000))}

    def resource(self,p,side,backend):
        peer='b' if side=='a' else 'a'
        return {'engine':'stl','instance':p['id'],'link':{'backend':backend,
                'underlay_local':self.ips['ip_'+side],'underlay_peer':self.ips['ip_'+peer],
                'local':p['addresses'][side],'peer':p['addresses'][peer]}}

    def test_mixed_modes_and_disjoint_claims(self):
        plans={}
        for index,name in enumerate(m.MODES):
            p=m.pair_plan(name,index,self.ips['ip_a'],self.ips['ip_b'],self.ports,plans)
            plans[name]=p
        self.assertEqual(len({p['id'] for p in plans.values()}),len(plans))
        self.assertEqual(len({p['payload_port'] for p in plans.values()}),len(plans))
        reserved={port for groups in self.ports.values() for group in groups.values() for port in group}
        self.assertTrue(all(p['payload_port'] not in reserved for p in plans.values()))
        nets=[ipaddress.ip_network(p['addresses']['a'],strict=False) for p in plans.values()]
        self.assertTrue(all(not n.overlaps(other) for i,n in enumerate(nets) for other in nets[:i]))
        for name,encap in m.IPSEC_MODES.items():
            p=plans[name]
            self.assertEqual(p['mode'],'ipsec')
            self.assertEqual(p['request']['encapsulation'],encap)
            self.assertEqual(ipaddress.ip_interface(p['addresses']['a']).network.prefixlen,31)
            for side in ('a','b'):
                v=self.resource(p,side,'ipsec-'+encap)
                self.assertEqual(m.validate_pair_resource(v,p,self.ips,side),v)
                v['link']['backend']='ipsec-esp' if encap=='nat-t' else 'ipsec-nat-t'
                with self.assertRaisesRegex(RuntimeError,'encapsulation differs'):
                    m.validate_pair_resource(v,p,self.ips,side)
        self.assertEqual(plans['masque']['request']['tcp_port'],self.ports['a']['host'][2])
        self.assertEqual(plans['wss']['request']['listen_port'],self.ports['a']['wg'][0])
        self.assertEqual(plans['quic']['request']['remote_forward_udp_port'],self.ports['b']['host'][1])

    def test_nat_t_selected_alone(self):
        p=m.pair_plan('ipsec-nat-t',0,self.ips['ip_a'],self.ips['ip_b'],self.ports,{})
        self.assertEqual(p['request']['encapsulation'],'nat-t')
        self.assertEqual(p['addresses'],{'a':'10.253.110.0/31','b':'10.253.110.1/31'})
        self.assertEqual(m.DEFAULT_MODES,('wss','quic','masque','ipsec'))
        v=self.resource(p,'a','ipsec-nat-t')
        v['link']['underlay_peer']=self.ips['ip_a']
        with self.assertRaisesRegex(RuntimeError,'resource differs'):
            m.validate_pair_resource(v,p,self.ips,'a')

if __name__=='__main__': unittest.main()
