import os
from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from dotenv import load_dotenv

# 1. Load configuration from .env
load_dotenv()

app = Flask(__name__)

# 2. Configuration - Uses .env or defaults if .env is missing
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///users_task3.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['JWT_SECRET_KEY'] = os.getenv('JWT_SECRET_KEY', 'prodigy-super-secret-key')

# 3. Initialize Extensions
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
jwt = JWTManager(app)

# 4. Database Model (Task Requirement: Include Roles)
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False) # Will store HASHED password
    role = db.Column(db.String(20), default='user') # For Role-Based Access Control

# Create the database and tables automatically
with app.app_context():
    db.create_all()

# --- API ENDPOINTS ---

# 5. USER REGISTRATION (Task Requirement: Hash passwords with Bcrypt)
@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({"error": "Missing username or password"}), 400

    # Hash the password before saving
    hashed_password = bcrypt.generate_password_hash(data['password']).decode('utf-8')
    
    new_user = User(
        username=data['username'],
        password=hashed_password,
        role=data.get('role', 'user') # Allows assigning 'admin' or 'user'
    )
    
    try:
        db.session.add(new_user)
        db.session.commit()
        return jsonify({"message": "User registered successfully"}), 201
    except:
        return jsonify({"error": "Username already exists"}), 400

# 6. LOGIN (Task Requirement: Generate and return JWT)
@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    user = User.query.filter_by(username=data.get('username')).first()
    
    # Check if user exists and password matches the hash
    if user and bcrypt.check_password_hash(user.password, data.get('password')):
        # Create a token that identifies this user
        access_token = create_access_token(identity=user.username)
        return jsonify(access_token=access_token), 200
    
    return jsonify({"message": "Invalid username or password"}), 401

# 7. PROTECTED ROUTE (Task Requirement: Access restricted by JWT)
@app.route('/profile', methods=['GET'])
@jwt_required()
def profile():
    current_user = get_jwt_identity()
    user = User.query.filter_by(username=current_user).first()
    return jsonify({
        "username": user.username,
        "role": user.role,
        "message": "This is a protected route!"
    }), 200

# 8. ADMIN ONLY ROUTE (Task Requirement: Role-Based Access Control)
@app.route('/admin-only', methods=['GET'])
@jwt_required()
def admin_only():
    current_user = get_jwt_identity()
    user = User.query.filter_by(username=current_user).first()
    
    if user.role != 'admin':
        return jsonify({"error": "Admin access required"}), 403
        
    return jsonify({"message": f"Welcome Admin {current_user}!"}), 200

if __name__ == '__main__':
    app.run(debug=True)