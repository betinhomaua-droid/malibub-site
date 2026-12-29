import unittest
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from external_pricing import register_external_price_audit, ensure_default_amount, parse_positive_amount, reprice_celto

class CeltoPricingTests(unittest.TestCase):
    def setUp(self):
        app=Flask(__name__)
        app.config.update(SQLALCHEMY_DATABASE_URI="sqlite://")
        db=SQLAlchemy(app)
        self.ctx=app.app_context()
        self.ctx.push()
        self.db=db
        class ExternalClient(db.Model):
            id=db.Column(db.Integer,primary_key=True)
            name=db.Column(db.String)
            default_amount=db.Column(db.Float)
        class Finance(db.Model):
            id=db.Column(db.Integer,primary_key=True)
            amount=db.Column(db.Float)
            kind=db.Column(db.String)
        class ExternalExam(db.Model):
            id=db.Column(db.Integer,primary_key=True)
            external_client_id=db.Column(db.Integer)
            clinic_id=db.Column(db.Integer)
            finance_id=db.Column(db.Integer)
        self.Client,self.Finance,self.Exam=ExternalClient,Finance,ExternalExam
        self.Audit=register_external_price_audit(db)
        db.create_all()
        ensure_default_amount(db)
    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()
    def test_migration_is_scoped_and_one_time(self):
        celto=self.Client(name=" CELTO ")
        other=self.Client(name="Outro")
        self.db.session.add_all([celto,other])
        self.db.session.flush()
        values=[(celto.id,25,"Entrada",None),(celto.id,60,"Entrada",None),
                (celto.id,35,"Entrada",None),(celto.id,60,"Saída",None),
                (other.id,60,"Entrada",None),(None,60,"Entrada",123)]
        ids=[]
        for cid,amount,kind,clinic in values:
            f=self.Finance(amount=amount,kind=kind)
            self.db.session.add(f)
            self.db.session.flush()
            ids.append(f.id)
            self.db.session.add(self.Exam(external_client_id=cid,clinic_id=clinic,finance_id=f.id))
        self.db.session.commit()
        args=(self.db,self.Client,self.Exam,self.Finance,self.Audit)
        r=reprice_celto(*args)
        self.assertEqual(r,{"to_35":1,"to_70":1,"unchanged_35":1,"skipped":1})
        self.assertEqual(self.db.session.get(self.Client,celto.id).default_amount,35)
        self.assertIsNone(self.db.session.get(self.Client,other.id).default_amount)
        self.assertEqual([self.db.session.get(self.Finance,i).amount for i in ids],[35,70,35,60,60,60])
        self.assertEqual(self.Audit.query.count(),2)
        self.assertEqual(sorted((a.old_amount,a.new_amount) for a in self.Audit.query.all()),[(25,35),(60,70)])
        self.assertIsNone(reprice_celto(*args))
        self.assertEqual(self.db.session.get(self.Finance,ids[1]).amount,70)
    def test_default_and_manual_override(self):
        self.assertEqual(parse_positive_amount("",35),35)
        self.assertEqual(parse_positive_amount("70,00",35),70)
        for raw in ("0","nan","inf","-35"):
            with self.assertRaises(ValueError): parse_positive_amount(raw,35)
        with self.assertRaises(ValueError): parse_positive_amount("",None)

if __name__=="__main__":
    unittest.main()
