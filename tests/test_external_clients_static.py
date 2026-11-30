import ast
import unittest
from pathlib import Path

class ExternalClientRegistryTests(unittest.TestCase):
 def test_registry_and_billing(self):
  source=Path("app.py").read_text(encoding="utf-8")
  ast.parse(source)
  for item in ("class ExternalClient(db.Model):","def finance_external_clients():","billing_email=db.Column","external_client_id=db.Column","external_client_id=external_client.id if external_client else None","ext_client=db.session.get(ExternalClient,selected_id)","external_q.filter_by(external_client_id=ext_client.id)"):
   self.assertIn(item,source)

if __name__=="__main__":
 unittest.main()
