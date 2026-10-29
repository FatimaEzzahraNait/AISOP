import os
import csv
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.exc import IntegrityError
from src.database.models_threat_intel import ThreatIntelIP

load_dotenv()
engine = create_engine(os.getenv("DATABASE_URL"))
Session = sessionmaker(bind=engine)
session = Session()

CSV_FILE = "data/threat_intel/feodo_ips.csv"
inserted = 0
skipped = 0

with open(CSV_FILE) as f:
    lines = [line for line in f if not line.startswith("#")]

reader = csv.DictReader(lines)

for row in reader:
    entry = ThreatIntelIP(
        ip=row["dst_ip"],
        malware=row["malware"],
        c2_status=row["c2_status"],
        first_seen=row["first_seen_utc"],
        last_online=row["last_online"]
    )
    session.add(entry)
    try:
        session.commit()
        inserted += 1
    except IntegrityError:
        session.rollback()
        skipped += 1

print(f"Terminé : {inserted} IP insérées, {skipped} doublons ignorés")
