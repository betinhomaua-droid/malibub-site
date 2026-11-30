import ast
import unittest
from pathlib import Path

class PriceTableHtmlTests(unittest.TestCase):
 def test_price_table_uses_plain_strings_for_markup_concatenation(self):
  source=Path("app.py").read_text(encoding="utf-8")
  ast.parse(source)
  section=source.split("def finance_price_tables():",1)[1].split('@app.post("/finance/tabelas/<int:pid>/excluir")',1)[0]
  self.assertIn("str(html_escape(p.exam_type))",section)
  self.assertIn("str(html_escape(name))",section)
  self.assertIn("str(csrf_field())",section)

if __name__=="__main__":
 unittest.main()
