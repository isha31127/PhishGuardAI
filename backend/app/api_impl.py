import json
from urllib.parse import urlsplit
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, Field
from app.config import settings
from app.db.database import connection
from app.security import hash_password, verify_password, make_token, read_token
from app.ml.predict import predict

router=APIRouter(); bearer=HTTPBearer(auto_error=False)
class Register(BaseModel):
    username:str=Field(min_length=2,max_length=50)
    email:EmailStr
    password:str=Field(min_length=8,max_length=72)
class Login(BaseModel): email:EmailStr; password:str
class Scan(BaseModel): url:str=Field(min_length=4,max_length=2048)
class Feedback(BaseModel): feedback:str=Field(pattern="^(false_positive|false_negative|correct)$")

def current_user(credentials:HTTPAuthorizationCredentials|None=Depends(bearer)):
    if not credentials: raise HTTPException(401,"Authentication required")
    subject=read_token(credentials.credentials)
    if not subject or not subject.isdigit(): raise HTTPException(401,"Invalid or expired token")
    with connection() as db: row=db.execute("SELECT id,username,email,role FROM users WHERE id=?",(int(subject),)).fetchone()
    if not row: raise HTTPException(401,"User not found")
    return dict(row)

def admin_user(user=Depends(current_user)):
    if user["role"] != "admin": raise HTTPException(403,"Administrator access required")
    return user

@router.get("/health")
def health(): return {"status":"ok"}
@router.post("/auth/register",status_code=201)
def register(data:Register):
    email=data.email.lower()
    role="admin" if settings.ADMIN_EMAIL and email==settings.ADMIN_EMAIL.lower() else "user"
    with connection() as db:
        if db.execute("SELECT id FROM users WHERE email=?",(email,)).fetchone(): raise HTTPException(409,"Email already registered")
        cur=db.execute("INSERT INTO users(username,email,password_hash,role) VALUES(?,?,?,?)",(data.username,email,hash_password(data.password),role))
        return {"id":cur.lastrowid,"username":data.username,"email":email,"role":role}
@router.post("/auth/login")
def login(data:Login):
    with connection() as db: user=db.execute("SELECT * FROM users WHERE email=?",(data.email.lower(),)).fetchone()
    if not user or not verify_password(data.password,user["password_hash"]): raise HTTPException(401,"Invalid email or password")
    return {"access_token":make_token(user["id"]),"token_type":"bearer"}
@router.get("/auth/me")
def me(user=Depends(current_user)): return user
@router.post("/scans",status_code=201)
def scan(data:Scan,user=Depends(current_user)):
    value=data.url.strip(); parsed=urlsplit(value if "://" in value else "http://"+value)
    if parsed.scheme not in {"http","https"} or not parsed.hostname or any(c.isspace() for c in value): raise HTTPException(422,"Enter a valid HTTP or HTTPS URL")
    try: result=predict(value)
    except ValueError: raise HTTPException(422,"Enter a valid HTTP or HTTPS URL, including a valid port if specified")
    if result["prediction"]=="unknown": raise HTTPException(503,"ML model is not trained. Train it first.")
    with connection() as db:
        cur=db.execute("INSERT INTO scans(user_id,url,prediction,confidence,risk_level,explanation) VALUES(?,?,?,?,?,?)",(user["id"],value,result["prediction"],result["confidence"],result["risk_level"],json.dumps(result)))
    return {"scan_id":cur.lastrowid,"url":value,**result}
@router.get("/scans")
def history(user=Depends(current_user),limit:int=Query(100,ge=1,le=500),offset:int=Query(0,ge=0)):
    with connection() as db: rows=db.execute("SELECT id,url,prediction,confidence,risk_level,created_at FROM scans WHERE user_id=? ORDER BY id DESC LIMIT ? OFFSET ?",(user["id"],limit,offset)).fetchall()
    return {"items":[dict(r) for r in rows],"limit":limit,"offset":offset}
@router.get("/scans/{scan_id}")
def detail(scan_id:int,user=Depends(current_user)):
    with connection() as db: row=db.execute("SELECT * FROM scans WHERE id=? AND user_id=?",(scan_id,user["id"])).fetchone()
    if not row: raise HTTPException(404,"Scan not found")
    data=dict(row); data["analysis"]=json.loads(data.pop("explanation")); return data
@router.delete("/scans/{scan_id}")
def delete(scan_id:int,user=Depends(current_user)):
    with connection() as db: cur=db.execute("DELETE FROM scans WHERE id=? AND user_id=?",(scan_id,user["id"]))
    if not cur.rowcount: raise HTTPException(404,"Scan not found")
    return {"message":"Scan deleted"}
@router.get("/dashboard/stats")
def stats(user=Depends(current_user)):
    with connection() as db:
        if user["role"]=="admin":
            total=db.execute("SELECT COUNT(*) FROM scans").fetchone()[0]; phish=db.execute("SELECT COUNT(*) FROM scans WHERE prediction='phishing'").fetchone()[0]
            users=db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        else:
            total=db.execute("SELECT COUNT(*) FROM scans WHERE user_id=?",(user["id"],)).fetchone()[0]
            phish=db.execute("SELECT COUNT(*) FROM scans WHERE user_id=? AND prediction='phishing'",(user["id"],)).fetchone()[0]; users=None
    result={"total_scans":total,"phishing_detected":phish,"legitimate_detected":total-phish,"role":user["role"]}
    if users is not None: result["registered_users"]=users
    return result
@router.post("/scans/{scan_id}/feedback",status_code=201)
def submit_feedback(scan_id:int,data:Feedback,user=Depends(current_user)):
    with connection() as db:
        if not db.execute("SELECT id FROM scans WHERE id=? AND user_id=?",(scan_id,user["id"])).fetchone(): raise HTTPException(404,"Scan not found")
        db.execute("INSERT INTO feedback(user_id,scan_id,feedback) VALUES(?,?,?)",(user["id"],scan_id,data.feedback))
    return {"message":"Feedback recorded"}

@router.get("/admin/overview")
def admin_overview(admin=Depends(admin_user)):
    with connection() as db:
        total=db.execute("SELECT COUNT(*) FROM scans").fetchone()[0]; phish=db.execute("SELECT COUNT(*) FROM scans WHERE prediction='phishing'").fetchone()[0]
        users=db.execute("SELECT COUNT(*) FROM users").fetchone()[0]; pending=db.execute("SELECT COUNT(*) FROM feedback").fetchone()[0]
        recent=db.execute("SELECT s.id,s.url,s.prediction,s.confidence,s.risk_level,s.created_at,u.email AS owner_email FROM scans s JOIN users u ON u.id=s.user_id ORDER BY s.id DESC LIMIT 25").fetchall()
    return {"total_scans":total,"phishing_detected":phish,"legitimate_detected":total-phish,"registered_users":users,"feedback_count":pending,"recent_scans":[dict(x) for x in recent]}
@router.get("/admin/scans")
def admin_scans(admin=Depends(admin_user),prediction:str|None=None,limit:int=Query(100,ge=1,le=500),offset:int=Query(0,ge=0)):
    sql="SELECT s.id,s.url,s.prediction,s.confidence,s.risk_level,s.created_at,u.email AS owner_email FROM scans s JOIN users u ON u.id=s.user_id"; args=[]
    if prediction in {"phishing","legitimate"}: sql+=" WHERE s.prediction=?"; args.append(prediction)
    sql+=" ORDER BY s.id DESC LIMIT ? OFFSET ?"; args.extend([limit,offset])
    with connection() as db: rows=db.execute(sql,args).fetchall()
    return {"items":[dict(r) for r in rows],"limit":limit,"offset":offset}
@router.get("/admin/scans/{scan_id}")
def admin_scan_detail(scan_id:int,admin=Depends(admin_user)):
    with connection() as db: row=db.execute("SELECT s.*,u.email AS owner_email,u.username AS owner_name FROM scans s JOIN users u ON u.id=s.user_id WHERE s.id=?",(scan_id,)).fetchone()
    if not row: raise HTTPException(404,"Scan not found")
    data=dict(row); data["analysis"]=json.loads(data.pop("explanation")); return data
@router.get("/admin/users")
def admin_users(admin=Depends(admin_user)):
    with connection() as db: rows=db.execute("SELECT u.id,u.username,u.email,u.role,u.created_at,COUNT(s.id) AS scan_count FROM users u LEFT JOIN scans s ON s.user_id=u.id GROUP BY u.id ORDER BY u.id DESC").fetchall()
    return {"items":[dict(r) for r in rows]}
