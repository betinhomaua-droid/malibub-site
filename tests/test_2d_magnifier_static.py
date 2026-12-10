import ast
import unittest
from pathlib import Path

class TwoDMagnifierTests(unittest.TestCase):
 def test_magnifier_is_inline_and_limited_to_2d_images(self):
  source=Path("app.py").read_text(encoding="utf-8")
  ast.parse(source)
  self.assertIn('is_2d_exam=any(',source)
  self.assertIn("openRadiologyMagnifier(this)",source)
  self.assertIn("if is_2d_exam and f.name.lower().endswith(('.jpg','.jpeg','.png','.webp'))",source)
  self.assertIn("dlg.showModal()",source)
  self.assertIn("zoomRadiologyMagnifier",source)
  self.assertIn("radiologyMagnifierViewport",source)

if __name__=="__main__":
 unittest.main()
