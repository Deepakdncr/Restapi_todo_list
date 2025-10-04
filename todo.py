from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from flask_jwt_extended import create_access_token
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta
import uuid
from functools import wraps

from flask_jwt_extended.exceptions import NoAuthorizationError, InvalidHeaderError
from jwt.exceptions import ExpiredSignatureError
from sqlalchemy.exc import SQLAlchemyError

app = Flask(__name__)

app.config['SQLALCHEMY_DATABASE_URI'] = 'mysql+mysqlconnector://root:root@localhost/tododb'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

app.config["JWT_SECRET_KEY"] = "supersecretkey"
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=1)
app.config["JWT_IDENTITY_CLAIM"] = "identity" 


db = SQLAlchemy(app)
jwt = JWTManager(app)

@app.errorhandler(422)
def handle_422(err):
    return jsonify({"error": "Unprocessable Entity", "details": str(err)}), 422

@app.errorhandler(NoAuthorizationError)
def handle_no_auth(err):
    return jsonify({"error": "Missing or invalid Authorization header"}), 401

@app.errorhandler(InvalidHeaderError)
def handle_invalid_header(err):
    return jsonify({"error": "Bad Authorization header"}), 422

@app.errorhandler(ExpiredSignatureError)
def handle_expired_token(err):
    return jsonify({"error": "Token has expired"}), 401

@app.errorhandler(404)
def handle_not_found(err):
    return jsonify({"error": "Resource not found"}), 404

@app.errorhandler(500)
def handle_server_error(err):
    return jsonify({"error": "Internal server error"}), 500

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)

class Todo(db.Model):
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    completed = db.Column(db.Boolean, default=False)
    priority = db.Column(db.Integer, default=1)  # 1: High, 2: Medium, 3: Low
    due_date = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

    owner = db.relationship('User', backref=db.backref('todos', lazy=True))

def validate_json(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not request.is_json:
            return jsonify({"error": "Request must be JSON"}), 400
        return f(*args, **kwargs)
    return decorated_function

@app.route("/register", methods=["POST"])
@validate_json
def register():
    try:
        data = request.get_json()
        
        if not data.get('username') or not data.get('password') or not data.get('email'):
            return jsonify({"error": "Username, email and password required"}), 400
        
        if len(data['password']) < 6:
            return jsonify({"error": "Password must be at least 6 characters"}), 400
        
        if User.query.filter_by(username=data['username']).first():
            return jsonify({"error": "Username already exists"}), 400
        
        if User.query.filter_by(email=data['email']).first():
            return jsonify({"error": "Email already registered"}), 400
        
        user = User(
            username=data['username'],
            email=data['email'],
            password_hash=generate_password_hash(data['password'])
        )
        db.session.add(user)
        db.session.commit()
        
        return jsonify({
            "message": "User registered successfully",
            "user": {
                "id": user.id,
                "username": user.username,
                "email": user.email
            }
        }), 201
        
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Database error occurred"}), 500

@app.route("/login", methods=["POST"])
@validate_json
def login():
    data = request.get_json()
    
    if not data.get('username') or not data.get('password'):
        return jsonify({"error": "Username and password required"}), 400
    
    user = User.query.filter_by(username=data['username']).first()
    
    if not user or not check_password_hash(user.password_hash, data['password']):
        return jsonify({"error": "Invalid credentials"}), 401
    
    if not user.is_active:
        return jsonify({"error": "Account is deactivated"}), 403
    
    access_token = create_access_token(identity=user.id)
    return jsonify({
        "access_token": access_token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email
        }
    }), 200

@app.route("/todos", methods=["POST"])
@jwt_required()
@validate_json
def create_todo():
    try:
        user_id = get_jwt_identity()
        data = request.get_json()

        title = data.get("title")
        if not title or not isinstance(title, str) or not title.strip():
            return jsonify({"error": "Title is required and must be a non-empty string"}), 400

        description = data.get("description", "")
        completed = data.get("completed", False)
        priority = data.get("priority", 1)
        
        if priority not in [1, 2, 3]:
            return jsonify({"error": "Priority must be 1 (Low), 2 (Medium), or 3 (High)"}), 400

        due_date = None
        if data.get("due_date"):
            try:
                due_date = datetime.fromisoformat(data["due_date"].replace('Z', '+00:00'))
            except ValueError:
                return jsonify({"error": "Invalid due_date format. Use ISO format"}), 400

        todo = Todo(
            title=title.strip(),
            description=description.strip() if isinstance(description, str) else "",
            completed=bool(completed),
            priority=priority,
            due_date=due_date,
            owner_id=user_id
        )
        
        db.session.add(todo)
        db.session.commit()

        return jsonify({
            "id": todo.id,
            "title": todo.title,
            "description": todo.description,
            "completed": todo.completed,
            "priority": todo.priority,
            "due_date": todo.due_date.isoformat() if todo.due_date else None,
            "created_at": todo.created_at.isoformat(),
            "owner_id": todo.owner_id
        }), 201
        
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Failed to create todo"}), 500

@app.route("/todos", methods=["GET"])
@jwt_required()
def get_todos():
    try:
        user_id = get_jwt_identity()
        
        page = request.args.get('page', 1, type=int)
        limit = request.args.get('limit', 10, type=int)
        
        completed = request.args.get('completed', type=str)
        priority = request.args.get('priority', type=int)
        
        if page < 1 or limit < 1 or limit > 100:
            return jsonify({"error": "Invalid pagination parameters"}), 400

        todos_query = Todo.query.filter_by(owner_id=user_id)
        
        if completed and completed.lower() in ['true', 'false']:
            todos_query = todos_query.filter_by(completed=completed.lower() == 'true')
        
        if priority and priority in [1, 2, 3]:
            todos_query = todos_query.filter_by(priority=priority)
        
        total = todos_query.count()
        
        todos_paginated = todos_query.order_by(Todo.created_at.desc()).paginate(
            page=page, per_page=limit, error_out=False
        )
        
        todos_list = [{
            "id": t.id,
            "title": t.title,
            "description": t.description,
            "completed": t.completed,
            "priority": t.priority,
            "due_date": t.due_date.isoformat() if t.due_date else None,
            "created_at": t.created_at.isoformat(),
            "updated_at": t.updated_at.isoformat(),
            "owner_id": t.owner_id,
        } for t in todos_paginated.items]
        
        return jsonify({
            "todos": todos_list,
            "pagination": {
                "page": page,
                "limit": limit,
                "total": total,
                "pages": todos_paginated.pages,
                "has_next": todos_paginated.has_next,
                "has_prev": todos_paginated.has_prev
            }
        })
        
    except SQLAlchemyError:
        return jsonify({"error": "Failed to fetch todos"}), 500

@app.route("/todos/<string:todo_id>", methods=["GET"])
@jwt_required()
def get_todo(todo_id):
    try:
        user_id = get_jwt_identity()
        todo = Todo.query.filter_by(id=todo_id, owner_id=user_id).first()
        
        if not todo:
            return jsonify({"error": "Todo not found"}), 404
            
        return jsonify({
            "id": todo.id,
            "title": todo.title,
            "description": todo.description,
            "completed": todo.completed,
            "priority": todo.priority,
            "due_date": todo.due_date.isoformat() if todo.due_date else None,
            "created_at": todo.created_at.isoformat(),
            "updated_at": todo.updated_at.isoformat(),
            "owner_id": todo.owner_id,
        })
        
    except SQLAlchemyError:
        return jsonify({"error": "Failed to fetch todo"}), 500

@app.route("/todos/<string:todo_id>", methods=["PUT"])
@jwt_required()
@validate_json
def update_todo(todo_id):
    try:
        user_id = get_jwt_identity()
        todo = Todo.query.filter_by(id=todo_id, owner_id=user_id).first()
        
        if not todo:
            return jsonify({"error": "Todo not found"}), 404
            
        data = request.get_json()
        
        if 'title' in data:
            if not data['title'] or not isinstance(data['title'], str):
                return jsonify({"error": "Title must be a non-empty string"}), 400
            todo.title = data['title'].strip()
            
        if 'description' in data:
            todo.description = data['description'].strip() if data['description'] else ""
            
        if 'completed' in data:
            todo.completed = bool(data['completed'])
            
        if 'priority' in data:
            if data['priority'] not in [1, 2, 3]:
                return jsonify({"error": "Priority must be 1, 2, or 3"}), 400
            todo.priority = data['priority']
            
        if 'due_date' in data:
            if data['due_date'] is None:
                todo.due_date = None
            else:
                try:
                    todo.due_date = datetime.fromisoformat(data['due_date'].replace('Z', '+00:00'))
                except ValueError:
                    return jsonify({"error": "Invalid due_date format"}), 400
        
        todo.updated_at = datetime.utcnow()
        db.session.commit()
        
        return jsonify({
            "message": "Todo updated successfully",
            "todo": {
                "id": todo.id,
                "title": todo.title,
                "description": todo.description,
                "completed": todo.completed,
                "priority": todo.priority,
                "due_date": todo.due_date.isoformat() if todo.due_date else None,
                "updated_at": todo.updated_at.isoformat()
            }
        })
        
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Failed to update todo"}), 500

@app.route("/todos/<string:todo_id>", methods=["DELETE"])
@jwt_required()
def delete_todo(todo_id):
    try:
        user_id = get_jwt_identity()
        todo = Todo.query.filter_by(id=todo_id, owner_id=user_id).first()
        
        if not todo:
            return jsonify({"error": "Todo not found"}), 404
            
        db.session.delete(todo)
        db.session.commit()
        
        return jsonify({"message": "Todo deleted successfully"})
        
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Failed to delete todo"}), 500

@app.route("/health", methods=["GET"])
def health_check():
    return jsonify({
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "database": "connected" if db.session.bind else "disconnected"
    })

@app.route("/", methods=["GET"])
def api_documentation():
    return jsonify({
        "message": "To-Do API",
        "version": "1.0.0",
        "endpoints": {
            "auth": {
                "POST /register": "Register new user",
                "POST /login": "Login and get JWT token"
            },
            "todos": {
                "GET /todos": "Get user's todos (with pagination)",
                "POST /todos": "Create new todo",
                "GET /todos/<id>": "Get specific todo",
                "PUT /todos/<id>": "Update todo",
                "DELETE /todos/<id>": "Delete todo"
            },
            "system": {
                "GET /health": "API health check"
            }
        }
    })

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)
