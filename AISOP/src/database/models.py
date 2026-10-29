from sqlalchemy import Column, Integer, Float, String, DateTime, JSON, ForeignKey
from sqlalchemy.orm import relationship, declarative_base
from datetime import datetime

Base = declarative_base()


class Log(Base):
    __tablename__ = "logs"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    source = Column(String, nullable=False)
    destination_port = Column(Integer)
    flow_duration = Column(Float)
    features = Column(JSON)
    predictions = relationship("Prediction", back_populates="log")


class Prediction(Base):
    __tablename__ = "predictions"
    id = Column(Integer, primary_key=True, index=True)
    log_id = Column(Integer, ForeignKey("logs.id"), nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow)
    model_name = Column(String, nullable=False)
    prediction_binary = Column(Integer)
    prediction_multiclass = Column(String)
    anomaly_score = Column(Float)
    log = relationship("Log", back_populates="predictions")
    alertes = relationship("Alerte", back_populates="prediction")


class Alerte(Base):
    __tablename__ = "alertes"
    id = Column(Integer, primary_key=True, index=True)
    prediction_id = Column(Integer, ForeignKey("predictions.id"), nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow)
    severite = Column(String, nullable=False)
    statut = Column(String, default="nouvelle")
    prediction = relationship("Prediction", back_populates="alertes")
