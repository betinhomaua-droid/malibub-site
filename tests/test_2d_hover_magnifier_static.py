import ast
import unittest
from pathlib import Path

class HoverMagnifierTests(unittest.TestCase):
 def test_hover_magnifier_and_existing_zoom(self):
  source=Path("app.py").read_text(encoding="utf-8")
  ast.parse(source)
  self.assertIn('id="radiologyHoverLens"',source)
  self.assertIn('toggleRadiologyHoverMagnifier',source)
  self.assertIn("img.addEventListener('pointermove'",source)
  self.assertIn("img.addEventListener('pointerleave'",source)
  self.assertIn("backgroundPosition=",source)
  self.assertIn("zoomRadiologyMagnifier",source)
  self.assertIn("setHover(true);dlg.showModal()",source)

if __name__=="__main__":
 unittest.main()
