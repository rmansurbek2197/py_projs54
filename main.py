from flask import Flask, jsonify, request
from flask_jwt_extended import JWTManager, jwt_required, create_access_token, get_jwt_identity
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config['JWT_SECRET_KEY'] = 'super-secret'
jwt = JWTManager(app)

users = {}

@app.route('/register', methods=['POST'])
def register():
    username = request.json.get('username')
    password = request.json.get('password')
    if username in users:
        return jsonify({'msg': 'Username already exists'}), 400
    users[username] = generate_password_hash(password)
    return jsonify({'msg': 'User created successfully'}), 201

@app.route('/login', methods=['POST'])
def login():
    username = request.json.get('username')
    password = request.json.get('password')
    if username not in users:
        return jsonify({'msg': 'Username does not exist'}), 400
    if not check_password_hash(users[username], password):
        return jsonify({'msg': 'Invalid password'}), 400
    access_token = create_access_token(identity=username)
    return jsonify(access_token=access_token), 200

@app.route('/protected', methods=['GET'])
@jwt_required
def protected():
    current_user = get_jwt_identity()
    return jsonify(logged_in_as=current_user), 200

@app.route('/change_password', methods=['POST'])
@jwt_required
def change_password():
    current_user = get_jwt_identity()
    old_password = request.json.get('old_password')
    new_password = request.json.get('new_password')
    if not check_password_hash(users[current_user], old_password):
        return jsonify({'msg': 'Invalid old password'}), 400
    users[current_user] = generate_password_hash(new_password)
    return jsonify({'msg': 'Password changed successfully'}), 200

@app.route('/delete_user', methods=['POST'])
@jwt_required
def delete_user():
    current_user = get_jwt_identity()
    del users[current_user]
    return jsonify({'msg': 'User deleted successfully'}), 200

@app.route('/get_users', methods=['GET'])
@jwt_required
def get_users():
    return jsonify(users), 200

@app.errorhandler(404)
def not_found(e):
    return jsonify({'msg': 'Not found'}), 404

@app.errorhandler(500)
def internal_server_error(e):
    return jsonify({'msg': 'Internal server error'}), 500

if __name__ == '__main__':
    app.run(debug=True)