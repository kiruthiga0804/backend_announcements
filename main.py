from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr
import mysql.connector
from datetime import datetime, timedelta, date
from random import randint
from fastapi_mail import FastMail, MessageSchema, ConnectionConfig
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import jwt, JWTError


app = FastAPI()

# Allow frontend (e.g., Angular or HTML/JS) to call API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # For dev only, restrict in production
    allow_methods=["*"],
    allow_headers=["*"]
)

# Email Config
conf = ConnectionConfig(
    MAIL_USERNAME="automation@iitmpravartak.net",
    MAIL_PASSWORD="Itjwh$1%852",
    MAIL_FROM="automation@iitmpravartak.net",
    MAIL_PORT=587,                      # for STARTTLS
    MAIL_SERVER="smtp.office365.com",  # e.g., if it's Microsoft 365
    MAIL_STARTTLS=True,
    MAIL_SSL_TLS=False,
    USE_CREDENTIALS=True
)

# Pydantic model for incoming data
class Announcement(BaseModel):
    announcement_date: date
    department: str
    information: str

# Models
class EmailRequest(BaseModel):
    email: EmailStr

class OTPVerifyRequest(BaseModel):
    email: EmailStr
    otp: str

# JWT configuration
SECRET_KEY = "supersecretkey"  # Change this to a secure key
ALGORITHM = "HS256"

# Dependency for protected routes
security = HTTPBearer()

def create_token(email: str):
    expire = datetime.utcnow() + timedelta(hours=1)
    to_encode = {"sub": email, "exp": expire}
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        return payload["sub"]
    except JWTError:
        raise HTTPException(status_code=403, detail="Invalid or expired token")

# Database config (update with your credentials)
def get_connection():
    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="Gvkbst@2002",
        database="daily_announcement"
    )

# Utility Functions for OTP
def store_otp_in_db(email: str, otp: str, expires_at: datetime):
    conn = get_connection()
    cursor = conn.cursor()
    query = """
        INSERT INTO email_otps (email, otp, expires_at)
        VALUES (%s, %s, %s)
    """
    cursor.execute(query, (email, otp, expires_at))
    conn.commit()
    cursor.close()
    conn.close()

def get_latest_valid_otp(email: str):
    conn = get_connection()
    cursor = conn.cursor(dictionary=True)
    query = """
        SELECT * FROM email_otps
        WHERE email = %s AND is_verified = FALSE
        ORDER BY created_at DESC LIMIT 1
    """
    cursor.execute(query, (email,))
    result = cursor.fetchone()
    cursor.close()
    conn.close()
    return result

def mark_otp_as_verified(otp_id: int):
    conn = get_connection()
    cursor = conn.cursor()
    query = "UPDATE email_otps SET is_verified = TRUE WHERE id = %s"
    cursor.execute(query, (otp_id,))
    conn.commit()
    cursor.close()
    conn.close()

# API: Send OTP
@app.post("/send-otp")
async def send_otp(request: EmailRequest):
    otp = str(randint(100000, 999999))
    expiry = datetime.utcnow() + timedelta(minutes=5)

    store_otp_in_db(request.email, otp, expiry)

    message = MessageSchema(
        subject="Your OTP Code",
        recipients=[request.email],
        body=f"Your OTP is {otp}. It will expire in 5 minutes.",
        subtype="plain"
    )

    fm = FastMail(conf)
    await fm.send_message(message)
    return {"success": True, "message": f"OTP sent to {request.email}"}

# API: Verify OTP
@app.post("/verify-otp")
def verify_otp(request: OTPVerifyRequest):
    data = get_latest_valid_otp(request.email)

    if not data:
        raise HTTPException(status_code=400, detail="No OTP found for this email")

    if datetime.utcnow() > data["expires_at"]:
        raise HTTPException(status_code=400, detail="OTP has expired")

    if request.otp != data["otp"]:
        raise HTTPException(status_code=400, detail="Invalid OTP")

    mark_otp_as_verified(data["id"])
    token = create_token(request.email)
    return {
        "success": True,
        "message": "OTP verified successfully",
        "token": token
    }




# ✅ Protected: Add Announcement
@app.post("/add-announcement")
def add_announcement(announcement: Announcement, user_email: str = Depends(verify_token)):
    try:
        conn = get_connection()
        cursor = conn.cursor()
        query = """
            INSERT INTO announcements (announcement_date, department, information)
            VALUES (%s, %s, %s)
        """
        cursor.execute(query, (
            announcement.announcement_date,
            announcement.department,
            announcement.information
        ))
        conn.commit()
        return {"success": True, "message": "Announcement saved successfully"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        cursor.close()
        conn.close()


# ✅ Protected: Get all announcements
@app.get("/announcements")
def get_announcements(user_email: str = Depends(verify_token)):
    try:
        conn = get_connection()
        cursor = conn.cursor(dictionary=True)
        query = "SELECT id, announcement_date, department, information, created_at FROM announcements ORDER BY announcement_date DESC"
        cursor.execute(query)
        announcements = cursor.fetchall()
        return {"success": True, "announcements": announcements}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        cursor.close()
        conn.close()


# ✅ Protected: Get today's announcements
@app.get("/announcements/today")
def get_today_announcements():
    try:
        conn = get_connection()
        cursor = conn.cursor(dictionary=True)
        today = date.today()
        query = """
            SELECT id, announcement_date, department, information, created_at
            FROM announcements
            WHERE announcement_date = %s
            ORDER BY announcement_date DESC
        """
        cursor.execute(query, (today,))
        announcements = cursor.fetchall()
        return {"success": True, "announcements": announcements}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        cursor.close()
        conn.close()
