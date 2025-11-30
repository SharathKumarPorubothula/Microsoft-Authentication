from flask import Flask, request, jsonify, render_template
import psycopg2
import pyotp
import qrcode
import base64
from io import BytesIO
from hashlib import sha256
from flask_cors import CORS

app = Flask(__name__)
CORS(app)  # Remove in production if not needed

# ======================================================
# DATABASE CONFIGURATION
# ======================================================
def get_db_conn():
    return psycopg2.connect(
        host="localhost",
        user="postgres",
        password="Naruto@148",   # CHANGE THIS IN PRODUCTION!
        port="5432",
        database="group_access"
    )

# ======================================================
# HOME PAGE
# ======================================================
@app.route("/")
def home():
    return render_template("index.html")

# ======================================================
# STEP 1: GENERATE QR CODE (FORGOT PASSWORD)
# ======================================================
@app.route("/generate_qr", methods=["POST"])
def generate_qr():
    email = request.form.get("email", "").strip().lower()

    if not email or "@" not in email:
        return jsonify({"status": "error", "msg": "Please enter a valid email"})

    conn = get_db_conn()
    cur = conn.cursor()

    # Check if user exists
    cur.execute("SELECT id, first_name FROM active_directory WHERE lower(user_email) = %s", (email,))
    user = cur.fetchone()

    if not user:
        conn.close()
        return jsonify({"status": "error", "msg": "No account found with this email"})

    # Generate fresh TOTP secret
    secret = pyotp.random_base32()

    # Save secret temporarily
    cur.execute("""
        UPDATE active_directory 
        SET totp_secret = %s, otp_verified = false 
        WHERE lower(user_email) = %s
    """, (secret, email))
    conn.commit()

    # Generate QR Code
    totp_uri = pyotp.TOTP(secret).provisioning_uri(
        name=user[1] or email.split("@")[0],
        issuer_name="sharath pvt ltd"
    )

    qr = qrcode.make(totp_uri)
    buffer = BytesIO()
    qr.save(buffer, format="PNG")
    img_base64 = base64.b64encode(buffer.getvalue()).decode()

    conn.close()
    return jsonify({
        "status": "success",
        "qr_image": img_base64,
        "msg": "Scan with Microsoft/Google Authenticator"
    })


# ======================================================
# STEP 2: VERIFY OTP
# ======================================================
@app.route("/verify_otp", methods=["POST"])
def verify_otp():
    email = request.form.get("email", "").strip().lower()
    otp = request.form.get("otp", "").strip()

    if len(otp) != 6 or not otp.isdigit():
        return jsonify({"status": "error", "msg": "Enter valid 6-digit code"})

    conn = get_db_conn()
    cur = conn.cursor()

    cur.execute("SELECT totp_secret FROM active_directory WHERE lower(user_email) = %s", (email,))
    row = cur.fetchone()

    if not row or not row[0]:
        conn.close()
        return jsonify({"status": "error", "msg": "No setup in progress. Generate QR first."})

    totp = pyotp.TOTP(row[0])

    if totp.verify(otp, valid_window=2):  # ±60 seconds tolerance
        # Mark as verified
        cur.execute("""
            UPDATE active_directory 
            SET otp_verified = true 
            WHERE lower(user_email) = %s
        """, (email,))
        conn.commit()
        conn.close()
        return jsonify({"status": "success", "msg": "OTP Verified! Set new password."})
    else:
        conn.close()
        return jsonify({"status": "error", "msg": "Wrong or expired code"})


# ======================================================
# STEP 3: RESET PASSWORD (WITH PROPER HASHING)
# ======================================================
@app.route("/reset_password", methods=["POST"])
def reset_password():
    email = request.form.get("email", "").strip().lower()
    new_pass = request.form.get("password", "")

    if len(new_pass) < 8:
        return jsonify({"status": "error", "msg": "Password must be 8+ characters"})

    # Hash exactly like your existing passwords
    hashed = sha256(new_pass.encode("utf-8")).hexdigest()

    conn = get_db_conn()
    cur = conn.cursor()

    # Check if OTP was verified
    cur.execute("SELECT otp_verified FROM active_directory WHERE lower(user_email) = %s", (email,))
    row = cur.fetchone()

    if not row or not row[0]:
        conn.close()
        return jsonify({"status": "error", "msg": "Complete OTP verification first"})

    # Update password + clear secrets
    cur.execute("""
        UPDATE active_directory 
        SET password = %s, 
            totp_secret = NULL, 
            otp_verified = false
        WHERE lower(user_email) = %s
    """, (hashed, email))

    conn.commit()
    conn.close()

    return jsonify({
        "status": "success",
        "msg": "Password changed successfully! You can now log in."
    })


# ======================================================
# RUN SERVER
# ======================================================
if __name__ == "__main__":
    print("="*60)
    print("ALGONOX PASSWORD RESET SYSTEM STARTED")
    print("Open → http://127.0.0.1:5000")
    print("="*60)
    app.run(host="0.0.0.0", port=5000, debug=True)