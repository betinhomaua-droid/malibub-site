import ast
import unittest
from pathlib import Path

class PanoramicMeasurementNoteTests(unittest.TestCase):
 def test_measurement_note_only_for_non_panoramic_reports(self):
  source=Path("app.py").read_text(encoding="utf-8")
  ast.parse(source)
  self.assertIn('is_panoramic="panor" in (e.exam_type or "").casefold()',source)
  self.assertIn('if not is_panoramic:\n   story += [Spacer(1,5*mm),Paragraph(escape(disclaimer_text),body)]',source)

if __name__=="__main__":
 unittest.main()
