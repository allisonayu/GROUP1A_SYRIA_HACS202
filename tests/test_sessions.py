#!/usr/bin/env python3
import runpy
from pathlib import Path
import unittest

Sessions=runpy.run_path(str(Path(__file__).resolve().parents[1]/'lifecycle.py'))['Sessions']

# check disconnects, group resets, and the two time limits
class SessionTests(unittest.TestCase):
    def test_unrelated_disconnect_does_not_end_session(self):
        s=Sessions(['a'],0);s.event('a',{'event':'authenticated','session':'one'},0)
        s.event('a',{'event':'disconnected','session':'other'},1)
        self.assertIsNone(s.evaluate('a',2,10,100))
    def test_group_waits_for_other_active_container(self):
        s=Sessions(['a','b'],0)
        for name in ['a','b']:s.event(name,{'event':'authenticated','session':name},0)
        s.event('a',{'event':'disconnected','session':'a'},1)
        self.assertFalse(s.ready())
        s.event('b',{'event':'disconnected','session':'b'},2)
        self.assertTrue(s.ready())
    def test_reconnecting_cannot_extend_total_time(self):
        s=Sessions(['a'],0);s.event('a',{'event':'authenticated','session':'old'},0)
        s.event('a',{'event':'authenticated','session':'new'},90)
        s.event('a',{'event':'disconnected','session':'old'},91)
        self.assertEqual(s.evaluate('a',101,200,100),'session timeout')
    def test_only_authenticated_activity_resets_idle_timer(self):
        s=Sessions(['a'],0);s.event('a',{'event':'authenticated','session':'one'},0)
        s.event('a',{'event':'activity','session':'unrelated'},9)
        self.assertEqual(s.evaluate('a',11,10,100),'idle timeout')

if __name__=='__main__':unittest.main()
