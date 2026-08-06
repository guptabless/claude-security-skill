Python Remediation Patterns Reference

Consult these secure coding patterns when proposing code fixes.

---

## 1. Input Validation (Pydantic / Marshmallow Schema Validation)
Vulnerable (Unvalidated Input):
```python
@app.post('/api/user')
def create_user(request):
    user_data = request.json  # Unsafe - no validation
    db.save(user_data)
```

Remediated (Runtime Validation with Pydantic):
```python
from pydantic import BaseModel, EmailStr, constr

class UserSchema(BaseModel):
    username: constr(min_length=3, max_length=30)
    email: EmailStr
    age: int

@app.post('/api/user')
def create_user(user_data: UserSchema):
    # Pydantic validates at runtime before the function executes
    db.save(user_data.dict())
    return {"success": True}
```

Alternative with Marshmallow:
```python
from marshmallow import Schema, fields, validate

class UserSchema(Schema):
    username = fields.Str(required=True, validate=validate.Length(min=3, max=30))
    email = fields.Email(required=True)
    age = fields.Int(required=True, validate=validate.Range(min=1))

user_schema = UserSchema()

@app.route('/api/user', methods=['POST'])
def create_user():
    errors = user_schema.validate(request.json)
    if errors:
        return {"errors": errors}, 400
    db.save(user_schema.load(request.json))
    return {"success": True}
```

---

## 2. SQL Injection (SQLAlchemy Parameterized Queries)
Vulnerable (String Concatenation):
```python
# DO NOT USE
user_email = request.args.get('email')
query = f"SELECT * FROM users WHERE email = '{user_email}'"
results = db.session.execute(query)
```

Remediated (Parameterized Queries with SQLAlchemy):
```python
from sqlalchemy import text

user_email = request.args.get('email')
query = text("SELECT * FROM users WHERE email = :email")
results = db.session.execute(query, {"email": user_email})
```

Remediated (Using ORM):
```python
from models import User

user_email = request.args.get('email')
user = User.query.filter_by(email=user_email).first()
```

---

## 3. Django QuerySet Injection
Vulnerable (Untrusted input in .extra() or .raw()):
```python
# DO NOT USE - attacker can inject SQL via filter parameter
filter_param = request.GET.get('filter')
users = User.objects.extra(where=[f"status = '{filter_param}'"])

# Similarly with .raw()
users = User.objects.raw(f"SELECT * FROM users WHERE id = {user_id}")
```

Remediated (Use safe ORM methods):
```python
from django.db.models import Q

# Safe: Use filter() with keyword arguments
filter_param = request.GET.get('filter')
users = User.objects.filter(status=filter_param)

# Safe: Use filter() with Q objects for complex queries
users = User.objects.filter(
    Q(status=filter_param) & Q(active=True)
)

# If raw SQL is absolutely required, use parameterized queries
users = User.objects.raw(
    "SELECT * FROM users WHERE id = %s",
    [user_id]
)
```

---

## 4. Unsafe Deserialization (Pickle & YAML)
Vulnerable (Pickle - can execute arbitrary code):
```python
import pickle

# Attacker sends malicious serialized object
user_data = pickle.loads(request.data)
```

Remediated (Use JSON or yaml.safe_load):
```python
import json
import yaml

# Use JSON for structured data
user_data = json.loads(request.data)

# For YAML, always use safe_load
config = yaml.safe_load(yaml_string)
```

---

## 5. Command Injection
Vulnerable (shell=True is dangerous):
```python
import subprocess

filename = request.args.get('filename')
# Attacker inputs '; rm -rf / ;' to execute arbitrary commands
subprocess.call(f"convert {filename}.jpg output.jpg", shell=True)
```

Remediated (Use list of arguments, no shell):
```python
import subprocess
import shlex

filename = request.args.get('filename')
# Safe: subprocess doesn't interpret shell metacharacters
subprocess.call(['convert', f'{filename}.jpg', 'output.jpg'])

# Alternative: Use shlex for safer parsing
safe_filename = shlex.quote(filename)
subprocess.call(['convert', f'{safe_filename}.jpg', 'output.jpg'])
```

---

## 6. Insecure Randomness (Secrets Module)
Vulnerable (random module is not cryptographically secure):
```python
import random
import string

# DO NOT USE for security-sensitive values
token = ''.join(random.choice(string.ascii_letters) for _ in range(32))
```

Remediated (secrets module for tokens/session IDs):
```python
import secrets

# Cryptographically secure random generation
token = secrets.token_hex(32)  # 64-character hex string
session_id = secrets.token_urlsafe(32)  # URL-safe base64
```

---

## 7. Insecure Cryptography (Bcrypt for Passwords)
Vulnerable (MD5 or SHA1 for passwords):
```python
import hashlib

password = request.form.get('password')
hashed = hashlib.sha1(password.encode()).hexdigest()  # WEAK
```

Remediated (Bcrypt or Argon2):
```python
import bcrypt

password = request.form.get('password')
salt = bcrypt.gensalt(rounds=12)
hashed = bcrypt.hashpw(password.encode(), salt)

# Verification
if bcrypt.checkpw(password.encode(), hashed):
    print("Password match")
```

Alternative with Argon2:
```python
from argon2 import PasswordHasher

ph = PasswordHasher()
hashed = ph.hash(password)

# Verification
try:
    ph.verify(hashed, password)
except:
    print("Password mismatch")
```

---

## 8. IDOR / Broken Object-Level Authorization
Vulnerable (Direct lookup without ownership check):
```python
@app.route('/api/documents/<int:doc_id>')
@login_required
def get_document(doc_id):
    # Attacker can view ANY document just by changing doc_id
    doc = Document.query.get(doc_id)
    return jsonify(doc.to_dict())
```

Remediated (Scope query to authenticated user):
```python
from flask import jsonify, current_user

@app.route('/api/documents/<int:doc_id>')
@login_required
def get_document(doc_id):
    # Query scoped to current user
    doc = Document.query.filter_by(
        id=doc_id,
        user_id=current_user.id
    ).first()
    
    if not doc:
        return {"error": "Document not found or access denied"}, 404
    
    return jsonify(doc.to_dict())
```

---

## 9. SSRF / Unsafe URL Fetching
Vulnerable (Fetching arbitrary user-supplied URLs):
```python
import requests

@app.route('/api/fetch-avatar', methods=['POST'])
def fetch_avatar():
    # Attacker inputs 'http://169.254.169.254/latest/meta-data/' to steal AWS credentials
    image_url = request.json.get('imageUrl')
    response = requests.get(image_url)
    return response.content
```

Remediated (Domain allowlist + protocol validation):
```python
import requests
from urllib.parse import urlparse

ALLOWED_DOMAINS = ['cdn.example.com', 'images.unsplash.com']

@app.route('/api/fetch-avatar', methods=['POST'])
def fetch_avatar():
    image_url = request.json.get('imageUrl')
    
    try:
        parsed_url = urlparse(image_url)
        
        # 1. Check domain allowlist
        if parsed_url.hostname not in ALLOWED_DOMAINS:
            return {"error": "Domain not allowed"}, 400
        
        # 2. Reject non-HTTP/HTTPS protocols
        if parsed_url.scheme not in ['http', 'https']:
            return {"error": "Invalid protocol"}, 400
        
        response = requests.get(image_url, timeout=3)
        return response.content
    except Exception as e:
        return {"error": "Invalid URL provided"}, 400
```

---

## 10. Path Traversal in File Operations
Vulnerable (Unsanitized filename):
```python
import os

@app.route('/api/upload', methods=['POST'])
def upload_file():
    # Attacker sets filename to '../../etc/cron.d/malicious'
    filename = request.form.get('filename')
    file_path = os.path.join('/uploads', filename)
    with open(file_path, 'wb') as f:
        f.write(request.files['file'].read())
```

Remediated (Random filename + path validation):
```python
import os
import uuid
from pathlib import Path

UPLOAD_DIR = Path('/uploads')
ALLOWED_EXTENSIONS = {'.png', '.jpg', '.jpeg', '.pdf'}

@app.route('/api/upload', methods=['POST'])
def upload_file():
    filename = request.form.get('filename')
    file_ext = Path(filename).suffix.lower()
    
    # 1. Validate extension
    if file_ext not in ALLOWED_EXTENSIONS:
        return {"error": "Invalid file type"}, 400
    
    # 2. Generate random filename to prevent path traversal
    safe_filename = f"{uuid.uuid4()}{file_ext}"
    safe_path = UPLOAD_DIR / safe_filename
    
    # 3. Verify path is within upload directory
    safe_path = safe_path.resolve()
    if not str(safe_path).startswith(str(UPLOAD_DIR.resolve())):
        return {"error": "Invalid path"}, 400
    
    with open(safe_path, 'wb') as f:
        f.write(request.files['file'].read())
    
    return {"success": True, "fileId": safe_filename}
```

---

## 11. Secrets in Environment Variables
Vulnerable (Hardcoded secrets):
```python
DATABASE_PASSWORD = "super_secret_password_123"
API_KEY = "sk_live_abcd1234"
```

Remediated (Environment variables with python-dotenv):
```python
import os
from dotenv import load_dotenv

load_dotenv()  # Load from .env file (add to .gitignore!)

DATABASE_PASSWORD = os.environ.get('DATABASE_PASSWORD')
API_KEY = os.environ.get('API_KEY')

if not DATABASE_PASSWORD or not API_KEY:
    raise ValueError("Missing required environment variables")
```

.env file (never commit to git):
```
DATABASE_PASSWORD=super_secret_password_123
API_KEY=sk_live_abcd1234
```

---

## 12. CSRF Protection (Flask-WTF)
Vulnerable (No CSRF token):
```python
@app.route('/api/delete-account', methods=['POST'])
@login_required
def delete_account():
    current_user.delete()
    return {"success": True}
```

Remediated (CSRF token validation):
```python
from flask_wtf.csrf import csrf_protect

@app.route('/api/delete-account', methods=['POST'])
@csrf_protect  # Validates CSRF token in form or X-CSRFToken header
@login_required
def delete_account():
    current_user.delete()
    return {"success": True}
```

In frontend template:
```html
<form method="POST" action="/api/delete-account">
    {{ csrf_token() }}
    <button type="submit">Delete Account</button>
</form>
```

---

## 13. Rate Limiting (Anti-Brute Force)
Vulnerable (Unthrottled authentication):
```python
@app.route('/api/login', methods=['POST'])
def login():
    # Open to unlimited credential stuffing
    user = authenticate(request.form['email'], request.form['password'])
    return user
```

Remediated (Rate limiting with Flask-Limiter):
```python
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)

@app.route('/api/login', methods=['POST'])
@limiter.limit("5 per 15 minutes")  # 5 attempts per 15 minutes
def login():
    user = authenticate(request.form['email'], request.form['password'])
    return user
```

---

## 14. Django CSRF & Security Headers
Vulnerable (Missing CSRF protection and headers):
```python
# views.py - no CSRF protection
def delete_post(request, post_id):
    Post.objects.get(id=post_id).delete()
    return redirect('/')
```

Remediated (CSRF decorator + security middleware):
```python
from django.views.decorators.http import require_http_methods
from django.views.decorators.csrf import csrf_protect

@csrf_protect  # Validates CSRF token
@require_http_methods(["POST"])
def delete_post(request, post_id):
    Post.objects.get(id=post_id).delete()
    return redirect('/')
```

settings.py (enable security middleware):
```python
MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',  # HTTPS redirects
    'django.middleware.csrf.CsrfViewMiddleware',  # CSRF protection
    ...
]

# Security headers
SECURE_SSL_REDIRECT = True  # Redirect HTTP to HTTPS
SESSION_COOKIE_SECURE = True  # Only send cookie over HTTPS
SESSION_COOKIE_HTTPONLY = True  # JS cannot access session cookie
CSRF_COOKIE_SECURE = True
CSRF_COOKIE_HTTPONLY = True

# Content Security Policy
SECURE_CONTENT_SECURITY_POLICY = {
    "default-src": ["'self'"],
    "script-src": ["'self'", "cdn.example.com"],
}
```
