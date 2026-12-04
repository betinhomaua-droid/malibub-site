import ast
import unittest
from pathlib import Path

class PanoramicReleaseTests(unittest.TestCase):
 def test_panoramic_ready_attachment_is_optional(self):
  source=Path("app.py").read_text(encoding="utf-8")
  ast.parse(source)
  self.assertIn('if not ready_files and "panor" not in (e.exam_type or "").casefold():',source)
  self.assertIn('Opcional para panorâmica: o exame já enviado pela clínica é suficiente para a análise.',source)
  self.assertIn('if request.form.get("release_confirmed")!="yes":',source)

if __name__=="__main__":
 unittest.main()
