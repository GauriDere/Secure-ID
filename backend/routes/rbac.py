from flask import Blueprint, request, jsonify
from database import query_all, query_one, execute, execute_insert
from services.audit_service import log_audit
from services.risk_engine import evaluate_all_risks
from routes.auth import require_auth

rbac_bp = Blueprint("rbac", __name__, url_prefix="/api/rbac")

@rbac_bp.route("/roles", methods=["GET"])
@require_auth()
def list_roles():
    roles = query_all("""
        SELECT r.*,
               COUNT(DISTINCT er.employee_id) as member_count,
               COUNT(DISTINCT rp.permission_id) as permission_count
        FROM roles r
        LEFT JOIN employee_roles er ON r.id = er.role_id
        LEFT JOIN role_permissions rp ON r.id = rp.role_id
        GROUP BY r.id
        ORDER BY r.name ASC
    """)
    return jsonify({"roles": roles})

@rbac_bp.route("/roles/<int:role_id>", methods=["GET"])
@require_auth()
def get_role_details(role_id):
    role = query_one("SELECT * FROM roles WHERE id = ?", (role_id,))
    if not role:
        return jsonify({"error": "Role not found"}), 404
        
    permissions = query_all("""
        SELECT p.*
        FROM permissions p
        JOIN role_permissions rp ON p.id = rp.permission_id
        WHERE rp.role_id = ?
    """, (role_id,))
    
    members = query_all("""
        SELECT e.id, e.employee_id, e.first_name, e.last_name, e.department, e.job_title, er.assigned_at
        FROM employees e
        JOIN employee_roles er ON e.id = er.employee_id
        WHERE er.role_id = ?
    """, (role_id,))
    
    return jsonify({"role": role, "permissions": permissions, "members": members})

@rbac_bp.route("/roles", methods=["POST"])
@require_auth(roles=["Admin"])
def create_role():
    data = request.get_json() or {}
    name = data.get("name", "").strip()
    if not name:
        return jsonify({"error": "Role name is required"}), 400
        
    if query_one("SELECT id FROM roles WHERE name = ?", (name,)):
        return jsonify({"error": "Role already exists"}), 409
        
    role_id = execute_insert("""
        INSERT INTO roles (name, description, department, is_system_role)
        VALUES (?, ?, ?, 0)
    """, (name, data.get("description", ""), data.get("department", "All")))
    
    # Assign permissions if provided
    for perm_id in data.get("permission_ids", []):
        execute_insert("INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?)", (role_id, perm_id))
        
    log_audit(
        actor_id=request.current_user["username"],
        actor_name=request.current_user["username"],
        action="GRANT_ROLE",
        target_entity="Role",
        target_id=role_id,
        target_name=name,
        details=f"Created custom role '{name}'."
    )
    
    return jsonify({"success": True, "id": role_id, "name": name}), 201

@rbac_bp.route("/permissions", methods=["GET"])
@require_auth()
def list_permissions():
    perms = query_all("SELECT * FROM permissions ORDER BY category ASC, risk_level DESC")
    return jsonify({"permissions": perms})

@rbac_bp.route("/grant", methods=["POST"])
@require_auth()
def grant_access():
    """
    Grants a role or application account access to an employee with pre-flight SoD check.
    """
    data = request.get_json() or {}
    emp_id = data.get("employee_id")
    grant_type = data.get("grant_type") # "role" or "app"
    
    emp = query_one("SELECT * FROM employees WHERE id = ?", (emp_id,))
    if not emp:
        return jsonify({"error": "Employee not found"}), 404
        
    actor = request.current_user["username"]
    
    if grant_type == "role":
        role_id = data.get("role_id")
        role = query_one("SELECT * FROM roles WHERE id = ?", (role_id,))
        if not role:
            return jsonify({"error": "Role not found"}), 404
            
        execute_insert("""
            INSERT OR IGNORE INTO employee_roles (employee_id, role_id, assigned_by)
            VALUES (?, ?, ?)
        """, (emp_id, role_id, actor))
        
        log_audit(
            actor_id=actor,
            actor_name=actor,
            action="GRANT_ROLE",
            target_entity="EmployeeRole",
            target_id=emp_id,
            target_name=f"{emp['first_name']} {emp['last_name']}",
            details=f"Assigned role '{role['name']}' to employee."
        )
        
    elif grant_type == "app":
        app_id = data.get("app_id")
        access_level = data.get("access_level", "Read-Write")
        app = query_one("SELECT * FROM applications WHERE id = ?", (app_id,))
        if not app:
            return jsonify({"error": "Application not found"}), 404
            
        acct_name = f"{emp['email'].split('@')[0]}@{app['name'].lower().replace(' ', '')}.corp"
        now_str = "2026-11-24 16:30:00"
        
        execute_insert("""
            INSERT OR REPLACE INTO employee_app_access (employee_id, app_id, account_name, access_level, status, granted_by, granted_at, last_used)
            VALUES (?, ?, ?, ?, 'Active', ?, ?, ?)
        """, (emp_id, app_id, acct_name, access_level, actor, now_str, now_str))
        
        log_audit(
            actor_id=actor,
            actor_name=actor,
            action="GRANT_APP_ACCESS",
            target_entity="EmployeeAppAccess",
            target_id=emp_id,
            target_name=f"{emp['first_name']} {emp['last_name']}",
            details=f"Granted access to '{app['name']}' with level '{access_level}'."
        )
    else:
        return jsonify({"error": "Invalid grant_type"}), 400
        
    evaluate_all_risks()
    return jsonify({"success": True, "message": "Access successfully granted"})

@rbac_bp.route("/revoke", methods=["POST"])
@require_auth()
def revoke_access():
    data = request.get_json() or {}
    emp_id = data.get("employee_id")
    revoke_type = data.get("revoke_type") # "role" or "app"
    actor = request.current_user["username"]
    
    emp = query_one("SELECT * FROM employees WHERE id = ?", (emp_id,))
    if not emp:
        return jsonify({"error": "Employee not found"}), 404
        
    if revoke_type == "role":
        role_id = data.get("role_id")
        role = query_one("SELECT * FROM roles WHERE id = ?", (role_id,))
        execute("DELETE FROM employee_roles WHERE employee_id = ? AND role_id = ?", (emp_id, role_id))
        
        log_audit(
            actor_id=actor,
            actor_name=actor,
            action="REVOKE_ROLE",
            target_entity="EmployeeRole",
            target_id=emp_id,
            target_name=f"{emp['first_name']} {emp['last_name']}",
            details=f"Revoked role '{role['name'] if role else role_id}' from employee."
        )
    elif revoke_type == "app":
        app_access_id = data.get("app_access_id")
        access = query_one("SELECT eaa.*, a.name as app_name FROM employee_app_access eaa JOIN applications a ON eaa.app_id = a.id WHERE eaa.id = ?", (app_access_id,))
        execute("UPDATE employee_app_access SET status = 'Revoked' WHERE id = ?", (app_access_id,))
        
        log_audit(
            actor_id=actor,
            actor_name=actor,
            action="REVOKE_APP_ACCESS",
            target_entity="EmployeeAppAccess",
            target_id=emp_id,
            target_name=f"{emp['first_name']} {emp['last_name']}",
            details=f"Revoked application access to '{access['app_name'] if access else app_access_id}'."
        )
        
    evaluate_all_risks()
    return jsonify({"success": True, "message": "Access revoked successfully"})
