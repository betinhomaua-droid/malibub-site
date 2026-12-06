import ast
import unittest
from pathlib import Path

class TMJSpacingTests(unittest.TestCase):
 def test_empty_editor_blocks_are_ignored_in_tmj_pdf(self):
  source=Path("app.py").read_text(encoding="utf-8")
  ast.parse(source)
  section=source.split('  report_blocks=rich_report_blocks(e.report_html,e.report)',1)[1].split('  story_tmj += [',1)[0]
  self.assertIn('if not visible_text:',section)
  self.assertIn('continue',section)
  self.assertIn('spaceBefore=0,spaceAfter=2',section)

if __name__=="__main__":
 unittest.main()
