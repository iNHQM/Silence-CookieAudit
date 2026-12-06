import sys, unittest, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from main import analyze
from common import render_report

class ToolTest(unittest.TestCase):
    def test_analysis(self):
        import json
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'c.json'; p.write_text(json.dumps([{'secure':False,'httpOnly':True,'sameSite':'none','value':'DO_NOT_PRINT'}])); r=analyze(str(p)); self.assertEqual(r['summary']['With review indicators'],1); self.assertNotIn('DO_NOT_PRINT',str(r))

    def test_report_escaping(self):
        page=render_report("Test", {"summary":{"x":"<script>alert(1)</script>"},"details":{},"notes":[]},0)
        self.assertNotIn("<script>alert(1)</script>",page)
        self.assertIn("&lt;script&gt;",page)
