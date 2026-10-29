import os
import json
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.exc import IntegrityError
from src.database.models_wazuh import WazuhAlerte
from datetime import datetime

load_dotenv()
engine = create_engine(os.getenv("DATABASE_URL"))
Session = sessionmaker(bind=engine)
session = Session()

ALERTS_FILE = "/var/ossec/logs/alerts/alerts.json"
inserted = 0
skipped = 0
errors = 0

with open(ALERTS_FILE) as f:
    for line in f:
        try:
            alert = json.loads(line)
        except json.JSONDecodeError:
            errors += 1
            continue

        rule = alert.get("rule", {})
        data = alert.get("data", {})
        mitre = rule.get("mitre", {})
        agent = alert.get("agent", {})

        timestamp_str = alert.get("timestamp", "")
        try:
            timestamp = datetime.strptime(timestamp_str[:19], "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            timestamp = datetime.utcnow()

        entry = WazuhAlerte(
            wazuh_id=alert.get("id"),
            timestamp=timestamp,
            rule_id=rule.get("id"),
            rule_level=rule.get("level"),
            rule_description=rule.get("description"),
            mitre_id=mitre.get("id"),
            mitre_tactic=mitre.get("tactic"),
            mitre_technique=mitre.get("technique"),
            src_ip=data.get("srcip"),
            full_log=alert.get("full_log"),
            agent_name=agent.get("name"),
            raw_data=alert
        )

        session.add(entry)
        try:
            session.commit()
            inserted += 1
        except IntegrityError:
            session.rollback()
            skipped += 1

print(f"Terminé : {inserted} alertes insérées, {skipped} doublons ignorés, {errors} lignes illisibles")
