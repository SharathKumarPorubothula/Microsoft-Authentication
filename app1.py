import os
import argparse
import datetime
import json
import random
import requests
import time
import pytz
import traceback
import logging
import pyotp
import qrcode
import base64
from io import BytesIO

from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
from datetime import datetime
from hashlib import sha256

from py_zipkin.zipkin import zipkin_span, ZipkinAttrs, create_http_headers_for_new_span
from py_zipkin.util import generate_random_64bit_string
#from db_utils import DB

app = Flask(__name__)
CORS(app)

# Configuration
idle_timeout = os.getenv('IDLE_TIMEOUT', 30)
logging.basicConfig(level=logging.INFO)

# Database configuration (from environment)
# db_config = {
#     'host': os.environ['HOST_IP'],
#     'user': os.environ['LOCAL_DB_USER'],
#     'password': os.environ['LOCAL_DB_PASSWORD'],
#     'port': os.environ['LOCAL_DB_PORT'],
# }

def get_db_conn():
    return psycopg2.connect(
        host="localhost",
        user="postgres",
        password="Naruto@148",   # CHANGE THIS IN PRODUCTION!
        port="5432",
        database="group_access"
    )

# Zipkin transport
def http_transport(encoded_span):
    body = encoded_span
    requests.post(
        'http://servicebridge:80/zipkin',
        data=body,
        headers={'Content-Type': 'application/x-thrift'})

def rand_sess_id():
    sid = 'S'
    for _ in range(3):
        sid = sid + str(random.randint(111, 999))
    return sid

# ======================================================
# EXISTING ROUTES (Your Original Code - Unchanged)
# ======================================================

@app.route('/login', methods=['POST', 'GET'])
def login():
    content = request.get_json(force=True)
    username = content.pop('username')
    password = content.pop('password')
    tenant_id = content.pop('tenant_id', None)

    attr = ZipkinAttrs(
        trace_id=generate_random_64bit_string(),
        span_id=generate_random_64bit_string(),
        parent_span_id=None,
        flags=None,
        is_sampled=False,
        tenant_id=tenant_id if tenant_id is not None else ''
    )

    with zipkin_span(
            service_name='generate_report',
            zipkin_attrs=attr,
            span_name='generate_report',
            transport_handler=http_transport,
            sample_rate=0.5
    ):
        logging.debug(f'Tenant ID: {tenant_id}')
        db_config['tenant_id'] = tenant_id
        db = DB('group_access', **db_config)
        try:
            users = db.get_all('active_directory')
            live_sessions = db.get_all('live_sessions')
        except Exception as e:
            message = f'Error fetching users from database: {e}'
            logging.exception(message)
            return jsonify({'flag': False, 'message': message})

        if users.empty:
            return jsonify({'flag': False, 'message': 'No users in the database.'})

        if username not in users.username.values:
            return jsonify({'flag': False, 'message': 'User Not Found.'})

        user = users.loc[users['username'] == username]
        hashed_pw = sha256(password.encode()).hexdigest()
        user_pw = user.password.values[0]
        user_status = user.status.values[0]

        if user_status == 0:
            return jsonify({'flag': False, 'message': 'Inactive user credentials'})

        if hashed_pw != user_pw:
            return jsonify({'flag': False, 'message': 'Password Incorrect.'})

        data = json.loads(user.drop(columns='password').to_json(orient='records'))[0]
        session_id = rand_sess_id()
        data['session_id'] = session_id
        IST = pytz.timezone('Asia/Kolkata')
        currentTS = datetime.now(IST).strftime('%Y-%m-%d %H:%M:%S')

        if username not in live_sessions.user.values:
            insert = "INSERT INTO `live_sessions` (`user`, `status`, `session_id`, `login`) VALUES (%s, %s, %s, %s)"
            db.execute(insert, params=[username, 'active', session_id, currentTS])
        else:
            update = "UPDATE `live_sessions` SET `session_id`=%s, `status`=%s, `login`=%s, `logout`=NULL WHERE `user`=%s"
            db.execute(update, params=[session_id, 'active', currentTS, username])

        return jsonify({'flag': True, 'message': 'Logged in successfully', 'data': data, 'idle_timeout': idle_timeout})

# (Keep all your other existing routes: logout, change_password, verify_session, etc.)
# ... [Your other routes remain unchanged]

@app.route('/logout', methods=['POST', 'GET'])
def logout():
    content = request.get_json(force=True)
    username = content.pop('username')
    session_id = content.pop('session_id')
    tenant_id = content.pop('tenant_id', None)

    with zipkin_span(service_name='user_auth_api', span_name='logout', transport_handler=http_transport, port=5003, sample_rate=0.05):
        db_config['tenant_id'] = tenant_id
        db = DB('group_access', **db_config)
        queue_db = DB('queues', **db_config)

        try:
            IST = pytz.timezone('Asia/Kolkata')
            currentTS = datetime.now(IST).strftime('%Y-%m-%d %H:%M:%S')
            update = "UPDATE `live_sessions` SET `status`= %s, `logout`= %s WHERE `user` = %s AND `session_id` = %s"
            db.execute(update, params=['closed', currentTS, username, session_id])
            queue_db.execute("UPDATE process_queue SET operator = %s WHERE operator = %s", params=[None, username])
            return jsonify({'flag': True, 'message': 'Logged out successfully'})
        except Exception as e:
            logging.exception("Logout failed")
            return jsonify({'flag': False, 'message': 'Error logging out.'})

@app.route('/change_password', methods=['POST', 'GET'])
def change_password():
    content = request.get_json(force=True)
    old_password = content.pop('old_password')
    new_password = content.pop('new_password')
    username = content.pop('username')
    tenant_id = content.pop('tenant_id', None)

    db_config['tenant_id'] = tenant_id
    db = DB('group_access', **db_config)

    users = db.get_all('active_directory')
    if username not in users.username.values:
        return jsonify({'flag': False, 'message': 'User Not Found.'})

    user = users.loc[users['username'] == username]
    if sha256(old_password.encode()).hexdigest() != user.password.values[0]:
        return jsonify({'flag': False, 'message': 'Old password incorrect'})

    hashed_new = sha256(new_password.encode()).hexdigest()
    db.execute("UPDATE active_directory SET password = %s WHERE username = %s", params=[hashed_new, username])
    return jsonify({'flag': True, 'message': 'Password changed successfully'})

# Keep all other existing routes (verify_session, change_status, etc.)

# ======================================================
# NEW: FORGOT PASSWORD WITH TOTP (FULLY INTEGRATED)
# ======================================================

@app.route('/forgot_password', methods=['POST'])
def forgot_password():
    content = request.get_json(force=True)
    email = content.get('email', '').strip().lower()
    tenant_id = content.get('tenant_id')

    if not email or '@' not in email:
        return jsonify({"flag": False, "message": "Invalid email address"})

    db_config['tenant_id'] = tenant_id
    db = DB('group_access')

    try:
        users_df = db.get_all('active_directory')
        print(users_df)
        matched = users_df[users_df['user_email'].str.lower() == email]
        if matched.empty:
            return jsonify({"flag": False, "message": "No account found with this email"})

        # Generate TOTP secret
        secret = pyotp.random_base32()

        # Save secret and reset verification flag
        db.execute("""
            UPDATE active_directory 
            SET totp_secret = %s, otp_verified = false 
            WHERE user_email = %s
        """, params=[secret, email])

        # Generate QR Code
        totp_uri = pyotp.TOTP(secret).provisioning_uri(
            name=email.split('@')[0],
            issuer_name="Algonox-Capgemini"
        )
        qr = qrcode.make(totp_uri)
        buffer = BytesIO()
        qr.save(buffer, format="PNG")
        qr_base64 = base64.b64encode(buffer.getvalue()).decode()

        return jsonify({
            "flag": True,
            "message": "Scan this QR code with Microsoft/Google Authenticator",
            "qr_image": qr_base64
        })

    except Exception as e:
        logging.exception("Forgot password QR generation failed")
        return jsonify({"flag": False, "message": "Server error. Please try again."})


@app.route('/verify_otp_fp', methods=['POST'])
def verify_otp_fp():
    content = request.get_json(force=True)
    email = content.get('email', '').strip().lower()
    otp = content.get('otp', '').strip()
    tenant_id = content.get('tenant_id')

    if len(otp) != 6 or not otp.isdigit():
        return jsonify({"flag": False, "message": "Enter valid 6-digit OTP"})

    db_config['tenant_id'] = tenant_id
    db = DB('group_access', **db_config)

    try:
        result = db.execute_("SELECT totp_secret FROM active_directory WHERE user_email = %s", params=[email])
        if result.empty or not result.iloc[0]['totp_secret']:
            return jsonify({"flag": False, "message": "No QR code generated. Please start again."})

        secret = result.iloc[0]['totp_secret']
        totp = pyotp.TOTP(secret)

        if totp.verify(otp, valid_window=2):
            db.execute("UPDATE active_directory SET otp_verified = true WHERE user_email = %s", params=[email])
            return jsonify({"flag": True, "message": "OTP Verified! You can now reset your password."})
        else:
            return jsonify({"flag": False, "message": "Invalid or expired OTP"})

    except Exception as e:
        logging.exception("OTP verification failed")
        return jsonify({"flag": False, "message": "Verification failed"})


@app.route('/reset_password_fp', methods=['POST'])
def reset_password_fp():
    content = request.get_json(force=True)
    email = content.get('email', '').strip().lower()
    new_password = content.get('new_password', '')
    tenant_id = content.get('tenant_id')

    if len(new_password) < 8:
        return jsonify({"flag": False, "message": "Password must be at least 8 characters"})

    db_config['tenant_id'] = tenant_id
    db = DB('group_access', **db_config)

    try:
        check = db.execute_("SELECT otp_verified FROM active_directory WHERE user_email = %s", params=[email])
        if check.empty or not check.iloc[0]['otp_verified']:
            return jsonify({"flag": False, "message": "Complete OTP verification first"})

        hashed = sha256(new_password.encode()).hexdigest()

        db.execute("""
            UPDATE active_directory 
            SET password = %s, totp_secret = NULL, otp_verified = false 
            WHERE user_email = %s
        """, params=[hashed, email])

        return jsonify({
            "flag": True,
            "message": "Password reset successfully! You can now log in."
        })

    except Exception as e:
        logging.exception("Password reset failed")
        return jsonify({"flag": False, "message": "Failed to reset password"})

# ======================================================
# HEALTH CHECK
# ======================================================
@app.route("/check_userauth_api", methods=['POST', 'GET'])
def check_userauth_api():
    return jsonify({"status": "True", "message": "userauth api is UP and running."})

# ======================================================
# RUN APP
# ======================================================
if __name__ == "__main__":
    print("="*60)
    print("ALGONOX USER AUTH API + FORGOT PASSWORD SYSTEM STARTED")
    print("Time:", datetime.now(pytz.timezone('Asia/Kolkata')).strftime('%Y-%m-%d %H:%M:%S IST'))
    print("="*60)
    app.run(host="0.0.0.0", port=5000, debug=False)