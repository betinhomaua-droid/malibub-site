import ast
import unittest
from pathlib import Path

class PanoramicPdfHeadingTests(unittest.TestCase):
 def test_panoramic_title_and_conditional_technique(self):
  source=Path("app.py").read_text(encoding="utf-8")
  ast.parse(source)
  self.assertIn('exam_heading="RADIOGRAFIA PANORÂMICA" if is_panoramic else "TOMOGRAFIA VOLUMÉTRICA POR FEIXE CÔNICO"',source)
  self.assertIn('Paragraph(exam_heading,ParagraphStyle("cbct_title"',source)
  self.assertIn('if not is_panoramic:\n   story += [Paragraph(escape(technique_text),compact_body)',source)
  self.assertIn('observation_heading="Observa-se no exame realizado:" if is_panoramic else "Observa-se no volume adquirido:"',source)
  self.assertIn('story += [Paragraph(observation_heading,observation_style)',source)

if __name__=="__main__":
 unittest.main()
