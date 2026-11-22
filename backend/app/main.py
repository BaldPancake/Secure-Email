
import os
import jwt

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy import or_
from pwdlib import PasswordHash

from app.database import engine
from app.database import SessionLocal
from app.models import User, UserPublicKey, PrivateKeyBackup
from app.schemas import UserRegistration, UserRegistrationResponse
from app.schemas import UserLogin, UserLoginResponse
from app.schemas import PublicKeyRegistration, PublicKeyResponse
from app.schemas import PrivateKeyBackupRequest

password_hash = PasswordHash.recommended()
security = HTTPBearer()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):
    secret_key = os.getenv("AUTH_SECRET_KEY")

    try:
        payload = jwt.decode(
            credentials.credentials,
            secret_key,
            algorithms=["HS256"]
        )

        user_id = int(payload["sub"])

    except (jwt.InvalidTokenError, KeyError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token"
        )

    user = db.query(User).filter(User.user_id == user_id).first()

    if not user or user.account_status != "Active":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive"
        )

    return user

app = FastAPI(
    title="Secure Email System API",
    description="Backend API for the FYP secure email system",
    version="1.0.0"
)

# Allow the React development server to communicate with FastAPI
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def root():
    return {"message": "Secure Email System Backend"}

@app.get("/api/health")
def health_check():
    return {
        "status": "running",
        "system": "Secure Email System"
    }


@app.get("/api/db-health")
def database_health_check():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))

        return {
            "status": "connected",
            "database": "secure_email_fyp"
        }

    except SQLAlchemyError:
        return {
            "status": "error",
            "message": "Database connection failed"
        }


@app.post(
    "/api/register",
    response_model=UserRegistrationResponse,
    status_code=status.HTTP_201_CREATED
)
def register_user(
    user_data: UserRegistration,
    db: Session = Depends(get_db)
):
    # Check for an existing username or email
    existing_user = db.query(User).filter(
        (User.username == user_data.username) |
        (User.email == user_data.email)
    ).first()

    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="Username or email already exists"
        )

    # Hash the password
    hashed_password = password_hash.hash(user_data.password)

    # Create the user
    new_user = User(
        username=user_data.username,
        email=user_data.email,
        password_hash=hashed_password
    )

    try:
        db.add(new_user)
        db.commit()
        db.refresh(new_user)

    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Username or email already exists"
        )

    return {
        "user_id": new_user.user_id,
        "username": new_user.username,
        "email": new_user.email,
        "message": "Account registered successfully"
    }

@app.post(
    "/api/login",
    response_model=UserLoginResponse,
    status_code=status.HTTP_200_OK
)
def login_user(
    login_data: UserLogin,
    db: Session = Depends(get_db)
):
    user = db.query(User).filter(
        or_(
            User.username == login_data.identifier,
            User.email == login_data.identifier
        )
    ).first()

    # Verify account and password
    if not user or not password_hash.verify(
        login_data.password,
        user.password_hash
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password"
        )

    # Prevent inactive accounts from logging in
    if user.account_status != "Active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is inactive"
        )

    # Generate JWT token
    secret_key = os.getenv("AUTH_SECRET_KEY")

    if not secret_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Authentication configuration error"
        )

    now = datetime.now(timezone.utc)

    token_payload = {
        "sub": str(user.user_id),
        "username": user.username,
        "iat": now,
        "exp": now + timedelta(minutes=30)
    }

    access_token = jwt.encode(
        token_payload,
        secret_key,
        algorithm="HS256"
    )

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "username": user.username,
        "message": "Login successful"
    }

@app.get("/api/me")
def get_my_account(
    current_user: User = Depends(get_current_user)
):
    return {
        "user_id": current_user.user_id,
        "username": current_user.username,
        "email": current_user.email
    }


@app.post("/api/keys", status_code=201)
def register_public_key(
    key_data: PublicKeyRegistration,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    # Find the latest key version for this algorithm
    latest_key = (
        db.query(UserPublicKey)
        .filter(
            UserPublicKey.user_id == current_user.user_id,
            UserPublicKey.crypto_config == key_data.crypto_config,
        )
        .order_by(UserPublicKey.key_version.desc())
        .first()
    )

    new_version = latest_key.key_version + 1 if latest_key else 1

    # Retire the previous active key of the same algorithm
    db.query(UserPublicKey).filter(
        UserPublicKey.user_id == current_user.user_id,
        UserPublicKey.crypto_config == key_data.crypto_config,
        UserPublicKey.key_status == "Active",
    ).update({"key_status": "Retired"})

    new_key = UserPublicKey(
        user_id=current_user.user_id,
        key_version=new_version,
        crypto_config=key_data.crypto_config,
        public_key=key_data.public_key,
        key_status="Active",
    )

    db.add(new_key)
    db.commit()
    db.refresh(new_key)

    return {
        "message": "Public key registered successfully.",
        "key_id": new_key.key_id,
        "key_version": new_key.key_version,
        "crypto_config": new_key.crypto_config,
    }


@app.get("/api/keys/{email}", response_model=list[PublicKeyResponse])
def get_public_keys(
    email: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    recipient = db.query(User).filter(User.email == email).first()

    if not recipient:
        raise HTTPException(status_code=404, detail="Recipient not found.")

    keys = db.query(UserPublicKey).filter(
        UserPublicKey.user_id == recipient.user_id,
        UserPublicKey.key_status == "Active",
    ).all()

    return [
        {
            "key_id": key.key_id,
            "crypto_config": key.crypto_config,
            "key_version": key.key_version,
            "public_key": key.public_key,
        }
        for key in keys
    ]


@app.post("/api/keys/{key_id}/backup")
def save_private_key_backup(
    key_id: int,
    backup_data: PrivateKeyBackupRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    key = db.query(UserPublicKey).filter(
        UserPublicKey.key_id == key_id,
        UserPublicKey.user_id == current_user.user_id,
    ).first()

    if not key:
        raise HTTPException(
            status_code=404,
            detail="Public key not found."
        )

    backup = db.query(PrivateKeyBackup).filter(
        PrivateKeyBackup.key_id == key_id
    ).first()

    if not backup:
        backup = PrivateKeyBackup(key_id=key_id)
        db.add(backup)

    backup.encrypted_backup = backup_data.encrypted_backup
    backup.salt = backup_data.salt
    backup.nonce = backup_data.nonce
    backup.kdf_algorithm = backup_data.kdf_algorithm
    backup.kdf_iterations = backup_data.kdf_iterations

    db.commit()

    return {
        "message": "Encrypted private-key backup saved successfully.",
        "key_id": key_id,
    }
