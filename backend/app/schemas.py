
from pydantic import BaseModel, EmailStr, Field
from typing import Literal


class UserRegistration(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class UserRegistrationResponse(BaseModel):
    user_id: int
    username: str
    email: EmailStr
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
