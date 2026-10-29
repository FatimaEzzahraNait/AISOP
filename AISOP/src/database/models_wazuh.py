from sqlalchemy import Column, Integer, Float, String, DateTime, JSON
from src.database.models import Base
from datetime import datetime


class WazuhAlerte(Base):
    __tablename__ = "wazuh_alertes"

    id = Column(Integer, primary_key=True, index=True)
    wazuh_id = Column(String, unique=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    rule_id = Column(String, index=True)
    rule_level = Column(Integer)
    rule_description = Column(String)
    mitre_id = Column(JSON)
    mitre_tactic = Column(JSON)
    mitre_technique = Column(JSON)
    src_ip = Column(String, index=True)
    full_log = Column(String)
    agent_name = Column(String)
    raw_data = Column(JSON)
