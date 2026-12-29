"""Reajuste único dos lançamentos externos da CELTO, com trilha de valores anteriores."""
from datetime import datetime
from decimal import Decimal, ROUND_HALF_UP
from sqlalchemy import inspect, text
import math

KEY = "2026-12-29-celto-35-70"


def register_external_price_audit(db):
    class ExternalPriceBatch(db.Model):
        __tablename__ = "external_price_batch"
        key = db.Column(db.String(100), primary_key=True)
        applied_at = db.Column(db.DateTime, nullable=False)
    class ExternalPriceAudit(db.Model):
        __tablename__ = "external_price_audit"
        id = db.Column(db.Integer, primary_key=True)
        batch_key = db.Column(db.String(100), nullable=False)
        external_exam_id = db.Column(db.Integer, nullable=False)
        finance_id = db.Column(db.Integer, nullable=False)
        old_amount = db.Column(db.Float, nullable=True)
        new_amount = db.Column(db.Float, nullable=False)
        changed_at = db.Column(db.DateTime, nullable=False)
        __table_args__ = (db.UniqueConstraint("batch_key", "finance_id", name="uq_external_price_batch_finance"),)
    return ExternalPriceAudit


def ensure_default_amount(db):
    cols = {c["name"] for c in inspect(db.engine).get_columns("external_client")}
    if "default_amount" not in cols:
        statement = ("ALTER TABLE external_client ADD COLUMN IF NOT EXISTS default_amount DOUBLE PRECISION"
                     if db.engine.dialect.name == "postgresql"
                     else "ALTER TABLE external_client ADD COLUMN default_amount FLOAT")
        db.session.execute(text(statement))
        db.session.commit()


def parse_positive_amount(raw, default=None):
    raw = (raw or "").strip()
    if not raw:
        if default is None:
            raise ValueError("Valor obrigatório")
        raw = str(default)
    value = round(float(raw.replace(",", ".")), 2)
    if value <= 0 or not math.isfinite(value):
        raise ValueError("Valor inválido")
    return value


def reprice_celto(db, ExternalClient, ExternalExam, Finance, Audit, logger=None):
    if db.session.execute(text("SELECT 1 FROM external_price_batch WHERE key=:key"), {"key": KEY}).first():
        return None
    clients = ExternalClient.query.filter(
        db.func.lower(db.func.trim(ExternalClient.name)) == "celto"
    ).with_for_update().all()
    if len(clients) != 1:
        db.session.rollback()
        if logger:
            logger.warning("CELTO reajuste não aplicado: cadastros externos correspondentes=%s", len(clients))
        return None
    now = datetime.utcnow()
    claimed = db.session.execute(text(
        "INSERT INTO external_price_batch (key, applied_at) VALUES (:key, :at) ON CONFLICT (key) DO NOTHING"
    ), {"key": KEY, "at": now})
    if claimed.rowcount != 1:
        db.session.commit()
        return None
    client = clients[0]
    client.default_amount = 35.0
    rows = db.session.query(ExternalExam.id, Finance).join(
        Finance, Finance.id == ExternalExam.finance_id
    ).filter(
        ExternalExam.external_client_id == client.id,
        ExternalExam.clinic_id.is_(None),
        Finance.kind == "Entrada"
    ).with_for_update(of=Finance).all()
    matched = ExternalExam.query.filter_by(external_client_id=client.id).count()
    counts = {"to_35": 0, "to_70": 0, "unchanged_35": 0, "skipped": matched - len(rows)}
    for exam_id, revenue in rows:
        old = revenue.amount
        is_sixty = old is not None and math.isfinite(old) and Decimal(str(old)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP) == Decimal("60.00")
        target = 70.0 if is_sixty else 35.0
        if old == target:
            counts["unchanged_35"] += 1
            continue
        counts["to_70" if is_sixty else "to_35"] += 1
        db.session.add(Audit(batch_key=KEY, external_exam_id=exam_id, finance_id=revenue.id,
                             old_amount=old, new_amount=target, changed_at=now))
        revenue.amount = target
    db.session.commit()
    if logger:
        logger.warning("CELTO reajuste concluído: para_35=%s, para_70=%s, já_35=%s, não_alterados_por_inconsistência=%s, padrão=35.00",
                       counts["to_35"], counts["to_70"], counts["unchanged_35"], counts["skipped"])
    return counts
