# Secure Email System Using Post-Quantum Cryptography

## 1. Project Overview

This project is a browser-based Secure Email System developed as a Final Year Project. It provides secure email communication through browser-side encryption and decryption, cryptographic key management, and encrypted private-key backup and recovery.

The system implements and compares two hybrid cryptographic configurations:

- **Traditional Configuration:** RSA-2048-OAEP with AES-256-GCM.
- **Post-Quantum Configuration:** ML-KEM-768 with HKDF-SHA-256 and AES-256-GCM.

Both configurations use AES-256-GCM to encrypt email content. The difference is how the AES encryption key is protected: RSA-2048-OAEP wraps the key in the traditional configuration, while ML-KEM-768 establishes shared secret material for key derivation in the post-quantum configuration.

The system was developed using React, Python FastAPI and MySQL, with Postfix and Dovecot providing email services.

## 2. System Features

- User registration and authentication.
- Secure email composition, sending and receiving.
- Browser-side email encryption and decryption.
- Support for encrypted file attachments.
- Traditional RSA and post-quantum ML-KEM cryptographic configurations.
- Cryptographic key generation and management.
- Private-key backup and recovery.
- Key version management and rotation.
- Performance evaluation of both cryptographic configurations.

## 3. Technologies Used

| Component | Technology |
|---|---|
| Frontend | React, JavaScript, CSS |
| Frontend Development Tool | Vite |
| Backend | Python, FastAPI |
| Database | MySQL |
| Database ORM | SQLAlchemy |
| Authentication | JWT (HS256) |
| Password Hashing | pwdlib |
| Traditional Cryptography | RSA-2048-OAEP, AES-256-GCM |
| Post-Quantum Cryptography | ML-KEM-768, HKDF-SHA-256 |
| Browser Cryptography | Web Crypto API and ML-KEM library |
| Email Services | Postfix (SMTP), Dovecot (IMAP) |
| Performance Monitoring | psutil |

## 4. System Requirements

The following software is required to set up the development environment:

- Python 3.14 or a compatible Python version.
- Node.js and npm.
- MySQL Server.
- A modern web browser (Google Chrome is recommended).
- Postfix and Dovecot email services, configured on a separate mail server or suitable environment.

## 5. Project Structure

The project contains the following main components:

```text
Secure-Email/
├── backend/
│   ├── app/schemas.py
│   ├── certificates/
│   ├── requirements.txt
│   └── ...
│
├── frontend/
│   ├── src/
│   ├── public/
│   ├── package.json
│   ├── package-lock.json
│   └── ...
│
├── README.md
└── .gitignore
```

*Note: The structure above shows the main project components. Refer to the actual repository for the complete file structure.*

## 6. Installation Instructions

### 6.1 Clone the Repository

```bash
git clone <repository-url>
cd Secure-Email
```

### 6.2 Backend Setup

Navigate to the backend directory:

```bash
cd backend
```

Create and activate a Python virtual environment:

**Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows PowerShell:**
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

Install the required Python dependencies:

```bash
pip install -r requirements.txt
```

The backend dependencies include FastAPI, SQLAlchemy, PyMySQL, JWT authentication libraries and psutil.

### 6.3 Frontend Setup

Open another terminal and navigate to the frontend directory:

```bash
cd frontend
```

Install the required dependencies:

```bash
npm ci
```

Build the frontend:

```bash
npm run build
```

## 7. Database Configuration

1. Install and start MySQL Server.
2. Create a MySQL database named `secure_email_fyp`.
3. Create a database user with the necessary permissions.
4. Import the provided SQL schema file to create the required database tables.

Example:

```sql
CREATE DATABASE secure_email_fyp;
```

Import the database schema using:

```bash
mysql -u secure_email_app -p secure_email_fyp < backend\app\schemas.py
```

The database contains the following main tables:

- `users`
- `user_public_keys`
- `private_key_backups`
- `email_records`
- `attachment_metadata`

## 8. Mail Server Configuration

The system uses Postfix and Dovecot to provide SMTP and IMAP services for sending and receiving emails.

### 8.1 Mail Server Environment

The mail server is hosted on a separate Ubuntu virtual machine with the following configuration:

| Component | Configuration |
|---|---|
| Operating System | Ubuntu 24.04 |
| Mail Transfer Agent | Postfix |
| Mail Access Service | Dovecot |
| SMTP Port | 25 |
| IMAP Port | 143 |
| Mail Server Address | Configure according to your network environment |
| Email Domain | securemail.test |

### 8.2 Configuration Requirements

Before running the system, ensure that:

1. Postfix is installed and configured to handle outgoing and incoming email.
2. Dovecot is installed and configured to provide IMAP access.
3. The `securemail.test` domain is configured in the mail server.
4. User mailboxes are created and accessible through Dovecot.
5. SMTP and IMAP services are running and reachable from the application environment.
6. The required mail server certificate is available to the backend for secure mail-server communication.

### 8.3 Service Management

Check the status of the mail services:

```bash
sudo systemctl status postfix
sudo systemctl status dovecot
```

Start or restart the services when necessary:

```bash
sudo systemctl restart postfix
sudo systemctl restart dovecot
```

The backend must be configured with the correct mail server address and SMTP/IMAP ports to communicate with these services.

## 9. Backend Configuration

### Authentication Secret Key

The backend uses an authentication secret key to sign and verify JWT tokens using the HS256 algorithm.

Generate a random secret key using Python:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Copy the generated value into the `AUTH_SECRET_KEY` variable in the backend `.env` file.

```env
AUTH_SECRET_KEY=your_generated_secret_key
```

For security purposes:
- Generate a separate secret key for each environment.
- Keep the actual `.env` file private and do not upload it to GitHub.
- Use `.env.example` as a template when setting up the project.
- Keep the same secret key while the application is running. Changing it will invalidate existing JWT tokens signed with the previous key.


Create a `.env` file in the backend directory and configure the following environment variables:

```env
DB_HOST=127.0.0.1
DB_PORT=3306
DB_NAME=secure_email_fyp
DB_USER=secure_email_app
DB_PASSWORD=your_database_password

AUTH_SECRET_KEY=your_secret_key

SMTP_HOST=your_mail_server_ip
SMTP_PORT=25

IMAP_HOST=your_mail_server_ip
IMAP_PORT=143
```

Replace the example values with the actual configuration of your environment. Do not upload the actual `.env` file or any passwords and secret keys to GitHub.

Ensure that the mail server is configured and accessible through the specified SMTP and IMAP addresses.

The backend also requires the mail server certificate at:

```text
backend/certificates/mail-securemail.crt
```

## 10. Running the System

### 10.1 Start the Backend

Navigate to the backend directory and activate the virtual environment.

Run the FastAPI application:

```bash
cd backend
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

The backend API will be available at:

```text
http://127.0.0.1:8000
```

### 10.2 Start the Frontend

Open another terminal and navigate to the frontend directory.

Start the Vite development server:

```bash
cd frontend
npm run dev -- --host 0.0.0.0
```

Open the local URL displayed in the terminal to access the application.

Ensure that the frontend API configuration points to the correct backend address.

For access from another device or virtual machine, configure the frontend and backend addresses according to the network environment.

## 11. How to Use the System

1. Open the application using a supported web browser.
2. Register a user account or log in with an existing account.
3. Select the required cryptographic configuration.
4. Generate or manage the cryptographic keys.
5. Compose an email and add attachments if required.
6. Send the email through the system.
7. Open the received email to decrypt and view its contents.
8. Use the key management functions to manage key versions and private-key backups.
9. Access the evaluation section to review the performance results of the cryptographic configurations.

## 12. Performance Evaluation

The system evaluates the performance of the traditional and post-quantum cryptographic configurations in a controlled virtualized environment.

The evaluation covers four payload categories:

- Text Only
- 1 MB
- 5 MB
- 10 MB

A total of 80 measured performance runs were conducted across both cryptographic configurations, excluding warm-up runs.

The evaluation considers:

- Key generation time.
- Key wrapping and encapsulation time.
- Key recovery and decapsulation time.
- Encryption and decryption time.
- Total processing time.
- CPU usage.
- Approximate peak JavaScript heap usage.
- Encrypted package size.
- Email delivery time.

## 13. Limitations

- The system is developed as an academic prototype and is intended for a controlled demonstration environment.
- The email domain and mail-server configuration are intended for the project environment rather than public email services.
- Google Chrome is recommended for the demonstration and evaluation because browser compatibility issues were encountered with ML-KEM operations in Firefox.
- The system requires a correctly configured MySQL database and accessible SMTP and IMAP services.
