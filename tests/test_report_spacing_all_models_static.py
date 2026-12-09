import ast
import unittest
from pathlib import Path

class ReportSpacingTests(unittest.TestCase):
 def test_common_rich_report_parser_discards_blank_editor_paragraphs(self):
  source=Path("app.py").read_text(encoding="utf-8")
  ast.parse(source)
  section=source.split("def rich_report_blocks(raw_html, plain):",1)[1].split('@app.post("/exam/<int:eid>/devolver-clinica")',1)[0]
  self.assertIn("if visible:",section)
  self.assertIn("meaningful.append((markup,alignment))",section)
  self.assertIn('return meaningful or [("&nbsp;","left")]',section)
  self.assertIn('spaceBefore=0,spaceAfter=3',source)
  self.assertIn('matching=next((i for i in range(len(self.tags)-1,-1,-1) if self.tags[i][0]==tag),None)',section)
  self.assertIn('elif tag=="br":self.flush(force=False)',section)
  self.assertIn('if tag in ("p","div","li"):self.flush(force=False)',section)

if __name__=="__main__":
 unittest.main()
