from pydantic import BaseModel
from datetime import datetime
from typing import Optional, Any


class LogOut(BaseModel):
    id: int
    timestamp: datetime
    source: str
    destination_port: Optional[int]
    flow_duration: Optional[float]
    features: Optional[Any]

    class Config:
        from_attributes = True


class PredictionOut(BaseModel):
    id: int
    log_id: int
    timestamp: datetime
    model_name: str
    prediction_binary: Optional[int]
    prediction_multiclass: Optional[str]
    anomaly_score: Optional[float]

    class Config:
        from_attributes = True


class AlerteOut(BaseModel):
    id: int
    prediction_id: int
    timestamp: datetime
    severite: str
    statut: str

    class Config:
        from_attributes = True


class StatsOut(BaseModel):
    total_logs: int
    total_predictions: int
    total_alertes: int
    alertes_par_type: dict
    alertes_par_statut: dict


class WazuhAlerteOut(BaseModel):
    id: int
    wazuh_id: str
    timestamp: datetime
    rule_id: str
    rule_level: int
    rule_description: str
    mitre_id: Optional[Any]
    mitre_tactic: Optional[Any]
    mitre_technique: Optional[Any]
    src_ip: Optional[str]
    full_log: Optional[str]
    agent_name: Optional[str]

    class Config:
        from_attributes = True


class ThreatIntelOut(BaseModel):
    ip: str
    is_malicious: bool
    malware: Optional[str] = None
    c2_status: Optional[str] = None
    source: Optional[str] = None
    otx_pulse_count: Optional[int] = None
    otx_reputation: Optional[int] = None


class ShapImportanceOut(BaseModel):
    feature: str
    importance_shap: float
