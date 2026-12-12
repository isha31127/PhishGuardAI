"""Promote an existing account to administrator: python set_admin.py email@example.com"""
import sys
from app.db.database import init_db, connection
if len(sys.argv)!=2: raise SystemExit("Usage: python set_admin.py email@example.com")
init_db()
with connection() as db:
    cur=db.execute("UPDATE users SET role='admin' WHERE email=?",(sys.argv[1].lower(),))
    if not cur.rowcount: raise SystemExit("No account found. Register the account first.")
print("Administrator role assigned.")
