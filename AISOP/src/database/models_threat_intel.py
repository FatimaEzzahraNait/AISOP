from sqlalchemy import Column, Integer, String, DateTime
from src.database.models import Base
from datetime import datetime


class ThreatIntelIP(Base):
    __tablename__ = "threat_intel_ips"

    id = Column(Integer, primary_key=True, index=True)
    ip = Column(String, unique=True, index=True)
    malware = Column(String)
    c2_status = Column(String)
    first_seen = Column(String)
    last_online = Column(String)
    source = Column(String, default="abuse.ch_feodotracker")
    imported_at = Column(DateTime, default=datetime.utcnow)
