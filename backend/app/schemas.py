
from pydantic import BaseModel, EmailStr, Field
from typing import Literal


class UserRegistration(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=8, max_length=128)


class UserRegistrationResponse(BaseModel):
    user_id: int
    username: str
    email: str
    message: str

class UserLogin(BaseModel):
    identifier: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=8, max_length=128)


class UserLoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    message: str


class PublicKeyRegistration(BaseModel):
    crypto_config: Literal["RSA", "ML-KEM"]
    public_key: str = Field(min_length=1)


class PublicKeyResponse(BaseModel):
    key_id: int
    crypto_config: str
    key_version: int
    public_key: str


class PrivateKeyBackupRequest(BaseModel):
    encrypted_backup: str = Field(min_length=1)
    salt: str = Field(min_length=1)
    nonce: str = Field(min_length=1)
    kdf_algorithm: Literal["PBKDF2-HMAC-SHA-256"]
    kdf_iterations: int = Field(gt=0)

class EncryptedEmailRequest(BaseModel):
    recipient_email: str = Field(min_length=3, max_length=255)
    recipient_key_id: int
    crypto_config: Literal["RSA", "ML-KEM"]
    encrypted_package: dict[str, str]
    attachments: list[AttachmentMetadataRequest] = Field(default_factory=list)

class EncryptedEmailResponse(BaseModel):
    message: str
    message_id: str
    email_delivery_time_ms: float

class AttachmentMetadataRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    mime_type: str = Field(min_length=1, max_length=255)
    file_size_bytes: int = Field(gt=0)