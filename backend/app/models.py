
from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    TIMESTAMP,
    Enum,
    ForeignKey,
    text,
)
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class User(Base):
    __tablename__ = "users"

    user_id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(50), nullable=False, unique=True)
    email = Column(String(255), nullable=False, unique=True)
    password_hash = Column(String(255), nullable=False)
    created_at = Column(TIMESTAMP, server_default=text("CURRENT_TIMESTAMP"))
    account_status = Column(
        Enum("Active", "Inactive"),
        server_default="Active"
    )


class UserPublicKey(Base):
    __tablename__ = "user_public_keys"

    key_id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.user_id"), nullable=False)
    key_version = Column(Integer, nullable=False)
    crypto_config = Column(Enum("RSA", "ML-KEM"), nullable=False)
    public_key = Column(Text, nullable=False)
    key_status = Column(
        Enum("Active", "Retired"),
        server_default="Active"
    )
    created_at = Column(TIMESTAMP, server_default=text("CURRENT_TIMESTAMP"))


class PrivateKeyBackup(Base):
    __tablename__ = "private_key_backups"

    backup_id = Column(Integer, primary_key=True, autoincrement=True)
    key_id = Column(
        Integer,
        ForeignKey("user_public_keys.key_id"),
        nullable=False,
        unique=True
    )
    encrypted_backup = Column(Text, nullable=False)
    salt = Column(String(255), nullable=False)
    nonce = Column(String(255), nullable=False)
    kdf_algorithm = Column(String(50), nullable=False)
    kdf_iterations = Column(Integer, nullable=False)
    created_at = Column(TIMESTAMP, server_default=text("CURRENT_TIMESTAMP"))


class EmailRecord(Base):
    __tablename__ = "email_records"

    email_id = Column(Integer, primary_key=True, autoincrement=True)
    sender_id = Column(Integer, ForeignKey("users.user_id"), nullable=False)
    recipient_id = Column(Integer, ForeignKey("users.user_id"), nullable=False)
    recipient_key_id = Column(
        Integer,
        ForeignKey("user_public_keys.key_id"),
        nullable=False
    )
    crypto_config = Column(Enum("RSA", "ML-KEM"), nullable=False)
    mail_message_id = Column(String(255))
    sent_at = Column(TIMESTAMP, server_default=text("CURRENT_TIMESTAMP"))


class AttachmentMetadata(Base):
    __tablename__ = "attachment_metadata"

    attachment_id = Column(Integer, primary_key=True, autoincrement=True)
    email_id = Column(
        Integer,
        ForeignKey("email_records.email_id"),
        nullable=False
    )
    filename = Column(String(255), nullable=False)
    mime_type = Column(String(255), nullable=False)
    file_size_bytes = Column(Integer, nullable=False)
    created_at = Column(TIMESTAMP, server_default=text("CURRENT_TIMESTAMP"))
