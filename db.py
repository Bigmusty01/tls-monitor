# db.py
from sqlalchemy import create_engine, Column, Integer, String, DateTime, ForeignKey
from sqlalchemy.orm import declarative_base, sessionmaker, relationship, scoped_session
from datetime import datetime
from flask_login import UserMixin

Base = declarative_base()

class User(UserMixin, Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String, unique=True, nullable=False)
    password = Column(String, nullable=False)
    domains = relationship("Certificate", back_populates="user", cascade="all, delete-orphan")

class Certificate(Base):
    __tablename__ = "certificates"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    hostname = Column(String)
    issuer = Column(String)
    subject = Column(String)
    not_before = Column(DateTime)
    not_after = Column(DateTime)
    days_to_expiry = Column(Integer)
    status = Column(String)
    fingerprint = Column(String)
    last_checked = Column(DateTime, default=datetime.utcnow)
    user = relationship("User", back_populates="domains")

# Use SQLite (file-based) for easy setup
engine = create_engine("sqlite:///certs.db", echo=False, connect_args={"check_same_thread": False})
Base.metadata.create_all(engine)

# Use scoped_session to avoid session detachment issues across threads/requests
SessionFactory = sessionmaker(bind=engine)
Session = scoped_session(SessionFactory)
