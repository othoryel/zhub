import unittest
from zapret_hub.netdiag import build_network_report, parse_resolvers


class NetworkDiagnosticTests(unittest.TestCase):
 def test_resolvers_are_validated_and_ipv6_scope_is_preserved(self):
  values=parse_resolvers('nameserver 192.168.1.1\nnameserver fe80::1%enp3s0\nnameserver not-an-ip\nnameserver 192.168.1.1\n')
  self.assertEqual(values,['192.168.1.1','fe80::1%enp3s0'])

 def test_report_shows_system_resolvers_and_selected_routes_with_caveat(self):
  calls=[]
  def route(target):
   calls.append(target)
   return {'device':'zh-tun' if target=='1.1.1.1' else 'enp3s0','gateway':'192.168.1.1','source':'192.168.1.149'}
  report=build_network_report('vpn','nameserver 192.168.1.1\n',route)
  self.assertEqual(report['mode'],'vpn');self.assertEqual(report['internet_route']['device'],'zh-tun')
  self.assertEqual(report['dns_servers'][0]['route']['device'],'enp3s0')
  self.assertIn('не доказывает отсутствие DNS-утечки',report['note'])
  self.assertIn('1.1.1.1',calls)
