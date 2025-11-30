🔐 Password Reset System (Flask + PostgreSQL + TOTP)

This project is a secure password reset system built using Flask, PostgreSQL, and TOTP-based 2-factor authentication (Google/Microsoft Authenticator).
Users can reset their password only after scanning a QR code and verifying a 6-digit OTP.

🚀 Features
✅ 1. Generate QR Code for OTP

User enters their email

System checks if the user exists

Generates a new TOTP secret

Creates a QR code that can be scanned using Google/Microsoft Authenticator

Returns the QR code as a Base64 PNG

✅ 2. OTP Verification

User enters the 6-digit OTP from their Authenticator app

System verifies using pyotp.TOTP

Allows a tolerance window of ±60 seconds

If verification succeeds → user can create a new password

✅ 3. Reset Password

Password must be 8+ characters

Password is hashed using SHA-256

Updates the password in PostgreSQL

Clears TOTP secret and verification flag

User can log in with the new password

🛠️ Tech Stack
Component	Technology
Backend Framework	Flask
Database	PostgreSQL (psycopg2)
OTP Generator	pyotp
QR Code Generator	qrcode
Hashing	SHA-256
API Response	JSON
CORS Support	flask-cors
📁 Project Structure
/project
│── app.py
│── templates/
│     └── index.html
│── requirements.txt
└── README.md

⚙️ API Endpoints
1️⃣ Generate QR Code

POST /generate_qr

Form-data:

email=<user_email>


Response:

{
  "status": "success",
  "qr_image": "<base64_png>",
  "msg": "Scan with Microsoft/Google Authenticator"
}

2️⃣ Verify OTP

POST /verify_otp

Form-data:

email=<user_email>
otp=<6_digit_code>


Response:

{
  "status": "success",
  "msg": "OTP Verified! Set new password."
}

3️⃣ Reset Password

POST /reset_password

Form-data:

email=<user_email>
password=<new_password>


Response:

{
  "status": "success",
  "msg": "Password changed successfully! You can now log in."
}

🗄️ Database Requirements

Your PostgreSQL table (active_directory) must contain the following fields:

Column	Purpose
user_email	User's email
first_name	Used in QR provisioning URI
password	SHA-256 hashed password
totp_secret	Temporary TOTP secret
otp_verified	Boolean flag to allow password reset
Example table update:
ALTER TABLE active_directory 
ADD COLUMN totp_secret TEXT,
ADD COLUMN otp_verified BOOLEAN DEFAULT false;

▶️ How to Run
1. Install Dependencies
pip install flask psycopg2 pyotp qrcode pillow flask-cors

2. Start Server
python app.py

3. Open in Browser
http://127.0.0.1:5000

🔒 Security Notes

⚠️ Replace hardcoded DB credentials before production
⚠️ Disable CORS unless needed
⚠️ Always use HTTPS for QR and OTP verification
⚠️ Consider upgrading hashing to bcrypt or argon2 for stronger security

👨‍💻 Author

Sharath Kumar
Secure OTP-based password reset workflow built with Flask + PostgreSQL.
