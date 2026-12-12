
import os
import jwt

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi import Body

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy import or_
from pwdlib import PasswordHash
from sqlalchemy import func

from app.database import engine
from app.database import SessionLocal
from app.models import (
    User,
    UserPublicKey,
    PrivateKeyBackup,
    AttachmentMetadata,
)
from app.schemas import UserRegistration, UserRegistrationResponse
from app.schemas import UserLogin, UserLoginResponse
from app.schemas import PublicKeyRegistration, PublicKeyResponse
from app.schemas import PrivateKeyBackupRequest
from app.models import EmailRecord
from app.schemas import EncryptedEmailRequest, EncryptedEmailResponse

import imaplib
import smtplib
import json

import ssl

from email.message import EmailMessage
from email import message_from_bytes
from email.policy import default
from email.utils import (
    make_msgid,
    parsedate_to_datetime,
    format_datetime,
)

import time
import psutil

password_hash = PasswordHash.recommended()
security = HTTPBearer()

SMTP_HOST = os.getenv("SMTP_HOST", "192.168.56.108")
SMTP_PORT = int(os.getenv("SMTP_PORT", "25"))
SMTP_DOMAIN = "securemail.test"

IMAP_HOST = os.getenv("IMAP_HOST", "192.168.56.108")
IMAP_PORT = int(os.getenv("IMAP_PORT", "143"))
IMAP_CERT = "certificates/mail-securemail.crt"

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
    allow_origins=[
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://192.168.56.1:5173",
    "https://192.168.56.1:5173",],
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


@app.get("/api/keys/{key_id}/backup")
def get_private_key_backup(
    key_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    key = db.query(UserPublicKey).filter(
        UserPublicKey.key_id == key_id,
        UserPublicKey.user_id == current_user.user_id,
    ).first()

    if not key:
        raise HTTPException(status_code=404, detail="Public key not found.")

    backup = db.query(PrivateKeyBackup).filter(
        PrivateKeyBackup.key_id == key_id
    ).first()

    if not backup:
        raise HTTPException(status_code=404, detail="Private-key backup not found.")

    return {
        "key_id": key_id,
        "encrypted_backup": backup.encrypted_backup,
        "salt": backup.salt,
        "nonce": backup.nonce,
        "kdf_algorithm": backup.kdf_algorithm,
        "kdf_iterations": backup.kdf_iterations,
    }

@app.post(
    "/api/emails/send",
    response_model=EncryptedEmailResponse
)
def send_email(
    request: EncryptedEmailRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    # Find recipient
    recipient = db.query(User).filter(
        User.email == request.recipient_email
    ).first()

    if not recipient:
        raise HTTPException(
            status_code=404,
            detail="Recipient account not found."
        )

    if recipient.account_status != "Active":
        raise HTTPException(
            status_code=400,
            detail="Recipient account is inactive."
        )

    # Verify recipient's public key
    recipient_key = db.query(UserPublicKey).filter(
        UserPublicKey.key_id == request.recipient_key_id,
        UserPublicKey.user_id == recipient.user_id,
        UserPublicKey.key_status == "Active",
        UserPublicKey.crypto_config == request.crypto_config,
    ).first()

    if not recipient_key:
        raise HTTPException(
            status_code=400,
            detail="Recipient public key is invalid or inactive."
        )

    # Check encrypted package fields
    if request.crypto_config == "RSA":
        required_fields = {
            "crypto_config",
            "wrapped_key",
            "nonce",
            "ciphertext",
        }
    else:
        required_fields = {
            "crypto_config",
            "encapsulated_key",
            "hkdf_salt",
            "nonce",
            "ciphertext",
        }

    if not required_fields.issubset(request.encrypted_package.keys()):
        raise HTTPException(
            status_code=400,
            detail="Encrypted package is incomplete."
        )

    if request.encrypted_package["crypto_config"] != request.crypto_config:
        raise HTTPException(
            status_code=400,
            detail="Encryption configuration mismatch."
        )

    # Validate attachment metadata
    allowed_types = {
        ".pdf": "application/pdf",
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    }

    total_attachment_size = 0

    for attachment in request.attachments:
        extension = os.path.splitext(attachment.filename)[1].lower()

        if extension not in allowed_types:
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported attachment type: {extension}"
            )

        if attachment.mime_type != allowed_types[extension]:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid MIME type for {attachment.filename}."
            )

        total_attachment_size += attachment.file_size_bytes

    if total_attachment_size > 10 * 1024 * 1024:
        raise HTTPException(
            status_code=400,
            detail="Total attachment size cannot exceed 10 MB."
        )

    # Create encrypted email message
    message_id = make_msgid(domain=SMTP_DOMAIN)

    email_message = EmailMessage()
    email_message["From"] = current_user.email
    email_message["To"] = recipient.email
    email_message["Subject"] = "Encrypted Secure Email"
    email_message["Message-ID"] = message_id

    # Only the encrypted package is included in the email
    email_message.set_content(
        json.dumps(request.encrypted_package)
    )

    try:
        start_time = time.perf_counter()

        with smtplib.SMTP(
            SMTP_HOST,
            SMTP_PORT,
            timeout=15
        ) as smtp:
            refused = smtp.send_message(
                email_message,
                from_addr=current_user.email,
                to_addrs=[recipient.email],
            )

        email_delivery_time_ms = (
            time.perf_counter() - start_time
        ) * 1000

        if refused:
            raise HTTPException(
                status_code=502,
                detail="Mail server rejected the recipient."
            )

    except HTTPException:
        raise
    except Exception as error:
        raise HTTPException(
            status_code=502,
            detail=f"SMTP delivery failed: {str(error)}"
        )

    # Save email and attachment metadata in MySQL
    email_record = EmailRecord(
        sender_id=current_user.user_id,
        recipient_id=recipient.user_id,
        recipient_key_id=recipient_key.key_id,
        crypto_config=request.crypto_config,
        mail_message_id=message_id,
    )

    try:
        db.add(email_record)
        db.flush()

        for attachment in request.attachments:
            db.add(
                AttachmentMetadata(
                    email_id=email_record.email_id,
                    filename=os.path.basename(attachment.filename),
                    mime_type=attachment.mime_type,
                    file_size_bytes=attachment.file_size_bytes,
                )
            )

        db.commit()

    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Email was sent, but saving its metadata failed."
        )

    return {
        "message": "Encrypted email sent successfully.",
        "message_id": message_id,
        "email_delivery_time_ms": round(email_delivery_time_ms, 2),
    }


@app.get("/api/emails/sent")
def get_sent_emails(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    sent_emails = (
        db.query(EmailRecord, User)
        .join(User, EmailRecord.recipient_id == User.user_id)
        .filter(EmailRecord.sender_id == current_user.user_id)
        .order_by(EmailRecord.sent_at.desc())
        .all()
    )

    results = []

    for email_record, recipient in sent_emails:
        attachments = (
            db.query(AttachmentMetadata)
            .filter(
                AttachmentMetadata.email_id == email_record.email_id
            )
            .all()
        )

        results.append({
            "email_id": email_record.email_id,
            "recipient": recipient.email,
            "crypto_config": email_record.crypto_config,
            "sent_at": email_record.sent_at,
            "attachments": [
                {
                    "filename": attachment.filename,
                    "file_size_bytes": attachment.file_size_bytes,
                }
                for attachment in attachments
            ],
        })

    return results


@app.post("/api/emails/inbox")
def get_inbox(
    imap_password: str = Body(..., embed=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not imap_password:
        raise HTTPException(
            status_code=400,
            detail="IMAP password is required."
        )

    context = ssl.create_default_context(cafile=IMAP_CERT)

    try:
        with imaplib.IMAP4(IMAP_HOST, IMAP_PORT, timeout=30) as mail:
            mail.starttls(ssl_context=context)
            mail.login(current_user.email, imap_password)

            status_code, _ = mail.select("INBOX", readonly=True)

            if status_code != "OK":
                raise HTTPException(status_code=500, detail="Could not open inbox.")

            status_code, data = mail.search(None, "ALL")

            if status_code != "OK":
                raise HTTPException(status_code=500, detail="Could not retrieve inbox.")

            message_ids = data[0].split()
            latest_ids = message_ids[-50:]
            messages = []

            if latest_ids:
                # Fetch all selected emails in one IMAP request
                status_code, fetched = mail.fetch(
                    b",".join(latest_ids),
                    "(UID BODY.PEEK[])"
                )

                if status_code != "OK":
                    raise HTTPException(
                        status_code=500,
                        detail="Could not fetch inbox messages."
                    )

                fetched_messages = []

                for item in fetched:
                    if not isinstance(item, tuple):
                        continue

                    import re

                    uid_match = re.search(rb"\bUID\s+(\d+)", item[0])

                    if not uid_match:
                        continue

                    uid = uid_match.group(1).decode()

                    parsed = message_from_bytes(
                        item[1],
                        policy=default
                    )

                    body_part = parsed.get_body(
                        preferencelist=("plain",)
                    )

                    if not body_part:
                        continue

                    try:
                        encrypted_package = json.loads(body_part.get_content())
                    except (json.JSONDecodeError, TypeError):
                        continue

                    email_message_id = parsed.get("Message-ID")

                    email_date = parsed.get("Date")

                    if email_date:
                        try:
                            parsed_date = parsedate_to_datetime(email_date)
                            email_date = parsed_date.isoformat()
                        except (TypeError, ValueError, OverflowError):
                            email_date = None

                    # Find the corresponding email record in MySQL
                    email_record = db.query(EmailRecord).filter(
                        EmailRecord.recipient_id == current_user.user_id,
                        EmailRecord.mail_message_id == email_message_id,
                    ).first()

                    fetched_messages.append({
                        "uid": uid,
                        "message_id": email_message_id,
                        "sender": parsed.get("From"),
                        "date": email_date,
                        "encrypted_package": encrypted_package,
                        "recipient_key_id": (
                            email_record.recipient_key_id if email_record else None
                        ),
                    })

                messages = list(reversed(fetched_messages))

            return {
                "messages": messages,
                "count": len(messages),
            }

    except imaplib.IMAP4.error:
        raise HTTPException(
            status_code=401,
            detail="IMAP authentication failed. Check your password."
        )
    except ssl.SSLError:
        raise HTTPException(
            status_code=502,
            detail="IMAP TLS verification failed."
        )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=502,
            detail="Could not connect to the mail server."
        )


@app.delete("/api/emails/inbox/{uid}")
def delete_inbox_email(
    uid: str,
    imap_password: str = Body(..., embed=True),
    current_user: User = Depends(get_current_user),
):
    if not uid.isdigit():
        raise HTTPException(status_code=400, detail="Invalid email identifier.")

    if not imap_password:
        raise HTTPException(status_code=400, detail="IMAP password is required.")

    context = ssl.create_default_context(cafile=IMAP_CERT)

    try:
        with imaplib.IMAP4(IMAP_HOST, IMAP_PORT, timeout=15) as mail:
            mail.starttls(ssl_context=context)
            mail.login(current_user.email, imap_password)

            status_code, _ = mail.select("INBOX")

            if status_code != "OK":
                raise HTTPException(status_code=500, detail="Could not open inbox.")

            status_code, _ = mail.uid(
                "STORE",
                uid,
                "+FLAGS",
                r"(\Deleted)"
            )

            if status_code != "OK":
                raise HTTPException(status_code=404, detail="Email could not be deleted.")

            mail.expunge()

            return {"message": "Email deleted successfully."}

    except imaplib.IMAP4.error:
        raise HTTPException(
            status_code=401,
            detail="IMAP authentication failed. Check your password."
        )
    except ssl.SSLError:
        raise HTTPException(
            status_code=502,
            detail="IMAP TLS verification failed."
        )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=502,
            detail="Could not connect to the mail server."
        )

@app.get("/api/evaluation/cpu")
def get_cpu_usage():
    cpu_usage = psutil.cpu_percent(interval=0.1)

    return {
        "cpu_usage_percent": cpu_usage
    }