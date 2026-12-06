import ast
import unittest
from pathlib import Path

class TMJReportTests(unittest.TestCase):
 def test_tmj_uses_dedicated_flow_and_omits_old_note(self):
  source=Path("app.py").read_text(encoding="utf-8")
  ast.parse(source)
  start=source.index(" if is_tmj_model:")
  end=source.index(" doc=SimpleDocTemplate(",start)
  tmj=source[start:end]
  self.assertIn("tdoc.build(story_tmj)",tmj)
  self.assertIn("rich_report_blocks(e.report_html,e.report)",tmj)
  self.assertNotIn("Os cortes transversais apresentam numerações",tmj)
  self.assertIn('is_tmj_model=("laudotmj" in model_name or "tmj" in model_name)',source)

if __name__=="__main__":
 unittest.main()
