from flask import Flask, render_template, request, redirect, session, jsonify, g
import mysql.connector
from werkzeug.security import generate_password_hash, check_password_hash
import jwt, datetime
from functools import wraps

app = Flask(__name__)
app.secret_key = "super_secure_secret_key"

# JWT config
JWT_SECRET = app.secret_key
JWT_ALGORITHM = "HS256"
JWT_EXP_MINUTES = 30

# MySQL connection
db = mysql.connector.connect(
    host="mysql-db",
    user="root",
    password="rootpassWord",
    database="secure_app"
)
cursor = db.cursor(dictionary=True)

# ================= JWT HELPERS =================

def generate_jwt(username, role):
    payload = {
        "sub": username,
        "role": role,
        "iat": datetime.datetime.utcnow(),
        "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=JWT_EXP_MINUTES)
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    if isinstance(token, bytes):
        token = token.decode()
    return token


def jwt_required(required_role=None):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            token = None
            auth_header = request.headers.get("Authorization", "")

            if auth_header.startswith("Bearer "):
                token = auth_header.split(" ")[1]
            else:
                token = request.cookies.get("access_token")

            if not token:
                return jsonify({"error": "Missing token"}), 401

            try:
                payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
            except jwt.ExpiredSignatureError:
                return jsonify({"error": "Token expired"}), 401
            except jwt.InvalidTokenError:
                return jsonify({"error": "Invalid token"}), 401

            g.jwt_payload = payload

            if required_role and payload.get("role") != required_role:
                return jsonify({"error": "Forbidden"}), 403

            return f(*args, **kwargs)
        return wrapper
    return decorator


# ================= BROWSER ROUTES =================

@app.route('/')
def home():
    return redirect('/login')


@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        cursor.execute("SELECT * FROM users WHERE username=%s", (username,))
        user = cursor.fetchone()

        if user and check_password_hash(user['password_hash'], password):
            session['user'] = user['username']
            session['role'] = user['role']

            if user['role'] == 'admin':
                return redirect('/admin')
            return redirect('/dashboard')

    return render_template('login.html')


@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = generate_password_hash(request.form['password'])

        cursor.execute(
            "INSERT INTO users (username,password_hash) VALUES (%s,%s)",
            (username, password)
        )
        db.commit()
        return redirect('/login')

    return render_template('register.html')


@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect('/login')
    return render_template('dashboard.html', user=session['user'])


@app.route('/admin')
def admin():
    if 'user' not in session or session['role'] != 'admin':
        return "Access denied", 403

    cursor.execute("SELECT id, username, role, created_at FROM users")
    users = cursor.fetchall()
    return render_template('admin.html', users=users)


@app.route('/logout')
def logout():
    session.clear()
    return redirect('/login')


# ================= API JWT ROUTES =================

@app.route('/api/login', methods=['POST'])
def api_login():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")

    cursor.execute("SELECT * FROM users WHERE username=%s", (username,))
    user = cursor.fetchone()

    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error":"Invalid credentials"}), 401

    token = generate_jwt(user["username"], user["role"])

    response = jsonify({"access_token": token, "role": user["role"]})
    response.set_cookie("access_token", token, httponly=True, secure=True)
    return response


@app.route('/api/me')
@jwt_required()
def api_me():
    return jsonify(g.jwt_payload)


@app.route('/api/admin/users')
@jwt_required(required_role="admin")
def api_admin_users():
    cursor.execute("SELECT id,username,role FROM users")
    return jsonify(cursor.fetchall())


if __name__ == '__main__':
    app.run(
        host="0.0.0.0",
        port=5000,
        ssl_context=('certs/cert.pem', 'certs/key.pem')
    )
