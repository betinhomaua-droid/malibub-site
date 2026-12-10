import ast
import unittest
from pathlib import Path

class StationaryMagnifierTests(unittest.TestCase):
 def test_image_remains_inline_and_lens_follows_cursor(self):
  source=Path("app.py").read_text(encoding="utf-8")
  ast.parse(source)
  self.assertIn('toggleInlineRadiologyMagnifier(this)',source)
  self.assertIn("class='radiology-inline-image'",source)
  self.assertIn("class='radiology-inline-lens'",source)
  self.assertIn("magnification=2.7",source)
  self.assertIn("document.addEventListener('pointermove'",source)
  self.assertIn("wrap.classList.add('magnifying')",source)
  magnifier=source.split(' magnifier_html="""',1)[1].split('"""\n body=f',1)[0]
  self.assertNotIn("dlg.showModal()",magnifier)

if __name__=="__main__":
 unittest.main()
