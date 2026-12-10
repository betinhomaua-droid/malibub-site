import ast
import unittest
from pathlib import Path

class HoverMagnifierTests(unittest.TestCase):
 def test_hover_magnifier_over_stationary_inline_image(self):
  source=Path("app.py").read_text(encoding="utf-8")
  ast.parse(source)
  self.assertIn("class='radiology-inline-lens'",source)
  self.assertIn('toggleInlineRadiologyMagnifier',source)
  self.assertIn("document.addEventListener('pointermove'",source)
  self.assertIn("document.addEventListener('pointerout'",source)
  self.assertIn("backgroundPosition=",source)
  self.assertIn("radiology-inline-image.magnifying",source)
  self.assertNotIn("openRadiologyMagnifier(this)",source)

if __name__=="__main__":
 unittest.main()
