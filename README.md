# Task 03: JWT-Based Authentication & Authorization

## Project Description
Implemented a secure authentication system using JSON Web Tokens (JWT) and Bcrypt password hashing.

## Key Features
* **User Registration**: Securely hashes passwords using Bcrypt before storage.
* **JWT Authentication**: Generates secure access tokens upon successful login.
* **Authorization**: Implemented protected routes using `@jwt_required()`.
* **RBAC**: Role-Based Access Control to restrict admin-level endpoints.

## Setup
1. Install dependencies: `pip install -r requirements.txt`
2. Run the application: `python app.py`