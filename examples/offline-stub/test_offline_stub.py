import unittest
from agent_demo import Tool, run
class T(unittest.TestCase):
    def test_allow_executes_once(self):
        t=Tool(); self.assertEqual(run("clean.example.com",t),"executed:clean.example.com"); self.assertEqual(t.calls,1)
    def test_block_never_executes(self):
        t=Tool(); run("evil.example.com",t); self.assertEqual(t.calls,0)
    def test_review_step_up(self):
        t=Tool(); self.assertEqual(run("review.example.com",t),"step-up required"); self.assertEqual(t.calls,0)
        run("review.example.com",t,approved=True); self.assertEqual(t.calls,1)
    def test_unavailable_fails_closed(self):
        t=Tool(); run("unknown.example.com",t); self.assertEqual(t.calls,0)
if __name__=="__main__": unittest.main()
