import unittest
from types import SimpleNamespace
from unittest.mock import patch
from zapret_hub import youtube_probe
from zapret_hub.youtube_probe import probe_youtube_video


class YoutubeProbeTests(unittest.TestCase):
 def test_video_probe_uses_bounded_range_and_does_not_return_signed_url(self):
  signed='https://rr4---sn.example.googlevideo.com/videoplayback?sig=private-token'
  result=SimpleNamespace(returncode=0,stdout='206 0.42 262144',stderr='')
  with patch('zapret_hub.youtube_probe.extract_video_url',return_value=signed),patch('zapret_hub.youtube_probe.subprocess.run',return_value=result) as run:
   point=probe_youtube_video('enp3s0')
  args=run.call_args.args[0];config=run.call_args.kwargs['input']
  self.assertIn('--range',args);self.assertIn('0-262143',args);self.assertIn('--interface',args);self.assertIn('enp3s0',args)
  self.assertNotIn(signed,args);self.assertIn('private-token',config)
  self.assertNotIn('private-token',str(point));self.assertTrue(point['ok']);self.assertEqual(point['bytes'],262144)

 def test_video_probe_reports_cdn_timeout_without_sensitive_details(self):
  with patch('zapret_hub.youtube_probe.extract_video_url',return_value='https://rr4---sn.example.googlevideo.com/videoplayback?sig=private-token'),patch('zapret_hub.youtube_probe.subprocess.run',return_value=SimpleNamespace(returncode=28,stdout='',stderr='timed out private-token')):
   point=probe_youtube_video('enp3s0')
  self.assertFalse(point['ok']);self.assertNotIn('private-token',str(point));self.assertEqual(point['url'],'YouTube video CDN')

 def test_video_probe_rejects_non_googlevideo_url(self):
  with patch('zapret_hub.youtube_probe.extract_video_url',return_value='https://attacker.invalid/stream'),patch('zapret_hub.youtube_probe.subprocess.run') as run:
   point=probe_youtube_video('enp3s0')
  run.assert_not_called();self.assertFalse(point['ok']);self.assertEqual(point['url'],'YouTube video CDN')

 def test_video_probe_uses_hub_proxy_for_vpn_route(self):
  proxy='socks5h://127.0.0.1:19876';result=SimpleNamespace(returncode=0,stdout='206 0.22 262144',stderr='')
  with patch('zapret_hub.youtube_probe.extract_video_url',return_value='https://rr4---sn.example.googlevideo.com/videoplayback'),patch('zapret_hub.youtube_probe.subprocess.run',return_value=result) as run:
   point=probe_youtube_video('enp3s0',proxy)
  args=run.call_args.args[0]
  self.assertIn('--proxy',args);self.assertIn(proxy,args);self.assertNotIn('--interface',args);self.assertTrue(point['ok'])

 def test_video_metadata_extraction_has_a_hard_timeout_and_no_retries(self):
  signed='https://rr4---sn.example.googlevideo.com/videoplayback?sig=private-token'
  result=SimpleNamespace(returncode=0,stdout=signed+'\n',stderr='')
  with patch.object(youtube_probe,'_cached_url',None),patch.object(youtube_probe.subprocess,'run',return_value=result) as run:
   self.assertEqual(youtube_probe.extract_video_url(),signed)
  args=run.call_args.args[0]
  self.assertIn('--retries',args);self.assertEqual(args[args.index('--retries')+1],'0')
  self.assertIn('--extractor-retries',args);self.assertEqual(args[args.index('--extractor-retries')+1],'0')
  self.assertEqual(run.call_args.kwargs['timeout'],12);self.assertNotIn('private-token',args)

 def test_video_probe_detects_throttling_and_handles_missing_ytdlp(self):
  slow=SimpleNamespace(returncode=0,stdout='206 5.2 131072 0.2',stderr='')
  with patch('zapret_hub.youtube_probe.extract_video_url',return_value='https://rr1---sn.example.googlevideo.com/videoplayback'),patch('zapret_hub.youtube_probe.subprocess.run',return_value=slow):
   point=probe_youtube_video(None)
  self.assertFalse(point['ok']);self.assertEqual(point['reason'],'throttled');self.assertLess(point['speed_kbps'],64.0)

  with patch('zapret_hub.youtube_probe.extract_video_url',side_effect=FileNotFoundError()):
   missing=probe_youtube_video('enp3s0')
  self.assertFalse(missing['ok']);self.assertEqual(missing['reason'],'ytdlp_missing')
