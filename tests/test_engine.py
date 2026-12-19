import tempfile
import threading
import unittest
from pathlib import Path
from zapret_hub.engine import StrategyEngine, ScanCancelled, healthy, score
from zapret_hub.service import Hub


def result(ok=(True,True),ms=100):
 return {'youtube':[{'url':'main','ok':ok[0],'ms':ms,'code':204 if ok[0] else 0}, {'url':'images','ok':ok[1],'ms':ms,'code':204 if ok[1] else 0}]}

class Fake(StrategyEngine):
 def __init__(self,path,answers):
  self.config_path=path;path.write_text('old');self.answers=answers;self.active='old';self.cancel=threading.Event()
  self.state={'mode':'zapret','strategy':'old','results':{},'ratings':{}};self.applied=[];self.tx=None;self.logs=[];self.comparisons=[];self.busy=''
 def zapret_running(self):return True
 def strategy_items(self):return [{'id':k,'name':k} for k in self.answers]
 def check(self):
  a=self.answers[self.active]
  if isinstance(a,Exception):raise a
  if callable(a):return a(self)
  return a
 def control_available(self):return True
 def save(self):pass
 def log(self,s,comparison=None):self.logs.append(s);self.comparisons.append(comparison)
 def save_undo(self,config,strategy):self.undo_config=config;self.state['undo_strategy']=strategy
 def write_transaction(self,tx):self.tx=tx
 def clear_transaction(self):self.tx=None
 def apply_strategy(self,item):self.active=item['id'];self.applied.append(self.active);self.config_path.write_text(self.active)
 def restore_config(self,text):self.active=text;self.config_path.write_text(text)

class EngineTests(unittest.TestCase):
 def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.path=Path(self.tmp.name)/'config'
 def tearDown(self):self.tmp.cleanup()
 def fake(self,answers):return Fake(self.path,answers)
 def test_youtube_images_do_not_hide_failure(self):self.assertFalse(healthy(result((False,True))))
 def test_scans_every_candidate_and_chooses_fastest_healthy(self):
  h=self.fake({'old':result((False,True)),'first':result(ms=400),'best':result(ms=40),'last':result(ms=200)})
  h.failover();self.assertEqual(h.applied[:3],['first','best','last']);self.assertEqual(h.state['strategy'],'best');self.assertIsNone(h.tx)
  self.assertEqual(h.undo_config,'old');self.assertEqual(h.state['undo_strategy'],'old')
  self.assertEqual(h.comparisons[-1]['before']['strategy'],'old');self.assertEqual(h.comparisons[-1]['after']['strategy'],'best')
 def test_availability_over_latency(self):
  h=self.fake({'old':result((False,False)),'fast':result((True,False),1),'slow':result(ms=900)})
  h.failover();self.assertEqual(h.state['strategy'],'slow')
 def test_no_regression(self):
  h=self.fake({'old':result((False,True)),'regression':result((True,False),1)})
  h.failover();self.assertEqual(h.active,'old');self.assertEqual(h.state['strategy'],'old')
 def test_no_candidate_restores(self):
  h=self.fake({'old':result((False,True)),'bad':RuntimeError('test error')})
  h.failover();self.assertEqual(self.path.read_text(),'old');self.assertIsNone(h.tx)
 def test_cancel_restores(self):
  def cancel(h):h.cancel.set();return result()
  h=self.fake({'old':result((False,True)),'cancel':cancel})
  with self.assertRaises(ScanCancelled):h.failover()
  self.assertEqual(self.path.read_text(),'old');self.assertFalse(h.state['scan']['running'])
 def test_second_round_failure_not_accepted(self):
  n=[0]
  def unstable(h):n[0]+=1;return result((n[0]%2==1,True),1)
  h=self.fake({'old':result((False,True),100),'flaky':unstable})
  h.failover();self.assertEqual(h.state['strategy'],'old')
 def test_final_confirmation_failure_restores(self):
  n=[0]
  def unstable(h):n[0]+=1;return result((n[0]<=2,True),10)
  h=self.fake({'old':result((False,True)),'flaky':unstable})
  h.failover();self.assertEqual(h.state['strategy'],'old')
 def test_recovery_journal_survives_failed_restore(self):
  h=self.fake({'old':result((False,True)),'bad':result((False,False))})
  h.restore_config=lambda _:(_ for _ in ()).throw(RuntimeError('restart failed'))
  with self.assertRaises(RuntimeError):h.failover()
  self.assertIsNotNone(h.tx)
  self.assertFalse(h.state['scan']['running']);self.assertIn('finished',h.state['scan'])
  self.assertTrue(any('Не удалось восстановить предыдущую конфигурацию' in message for message in h.logs))
 def test_force_ranks_when_original_is_healthy(self):
  h=self.fake({'old':result(ms=900),'new':result(ms=30)})
  h.failover(force=True);self.assertEqual(h.state['strategy'],'new')
 def test_healthy_hour_does_not_restart(self):
  h=self.fake({'old':result(),'new':result(ms=1)})
  h.failover();self.assertEqual(h.applied,[])
 def test_invalid_manual_id_no_transaction(self):
  h=self.fake({'old':result()})
  with self.assertRaises(ValueError):h.failover('missing')
  self.assertIsNone(h.tx)
 def test_manual_broken_strategy_not_applied(self):
  h=self.fake({'old':result((False,True)),'bad':result((False,True),10)})
  h.failover('bad');self.assertEqual(h.active,'old')
 def test_fail_fast_pruning_skips_second_round_and_records_rating(self):
  calls={'bad':0}
  def bad(h):
   calls['bad']+=1
   return result((False,False),20)
  h=self.fake({'old':result((False,True)),'bad':bad})
  h.failover()
  self.assertEqual(calls['bad'],1)
  self.assertIn('bad',h.state['ratings'])
  self.assertFalse(h.state['ratings']['bad']['ok'])
  self.assertTrue(h.state['ratings']['bad'].get('pruned'))
 def test_candidate_ordering_prefers_favorites_then_fastest_working(self):
  h=self.fake({'old':result((False,True)),'slow':result(ms=300),'fast':result(ms=30),'fav':result(ms=100)})
  h.state['favorites']=['fav']
  h.state['ratings']={'slow':{'ok':True,'ms':300},'fast':{'ok':True,'ms':30}}
  h.failover()
  self.assertEqual(h.applied[:3],['fav','fast','slow'])
 def test_quick_mode_stops_on_first_confirmed_healthy(self):
  h=self.fake({'old':result((False,False)),'first':result(ms=120),'second':result(ms=20)})
  h.failover(quick=True)
  self.assertEqual(h.applied,['first'])
  self.assertEqual(h.state['strategy'],'first')

class ScheduleTests(unittest.TestCase):
 def hub(self):
  h=object.__new__(Hub);h.lock=threading.Lock();h.processes=[];h.calls=[]
  h.state={'next_check':100,'auto':True,'mode':'zapret'};h.save=lambda:None;h.log=lambda _:None;h.action=lambda req:h.calls.append(req)
  return h
 def test_due_runs_once(self):
  h=self.hub();h.tick(100);h.tick(101);self.assertEqual(len(h.calls),1);self.assertGreaterEqual(h.state['next_check'],3700)
 def test_busy_does_not_skip_hour(self):
  h=self.hub();h.lock.acquire();h.tick(100);self.assertEqual(h.state['next_check'],100);h.lock.release();h.tick(101);self.assertEqual(len(h.calls),1)
 def test_disabled_or_vpn_does_not_scan(self):
  h=self.hub();h.state['mode']='vpn';h.tick(100);self.assertFalse(h.calls)
  h.state.update(mode='zapret',auto=False);h.tick(100);self.assertFalse(h.calls)
 def test_due_check_does_not_select_strategy_when_auto_selection_is_disabled(self):
  h=self.hub();h.state['auto_strategy']=False
  h.tick(100)
  self.assertEqual(h.calls,[{'op':'check'}])
