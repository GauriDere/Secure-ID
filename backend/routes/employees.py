from flask import Blueprint, request, jsonify
from database import query_all, query_one, execute, execute_insert
from services.audit_service import log_audit
from services.risk_engine import evaluate_employee_risk, evaluate_all_risks
from routes.auth import require_auth

employees_bp = Blueprint("employees", __name__, url_prefix="/api/employees")

@employees_bp.route("", methods=["GET"])
@require_auth()
def list_employees():
    department = request.args.get("department")
    status = request.args.get("status")
    search = request.args.get("search", "").strip()
    risk_level = request.args.get("risk_level")
    
    sql = "SELECT e.*, m.first_name as manager_first, m.last_name as manager_last FROM employees e LEFT JOIN employees m ON e.manager_id = m.id WHERE 1=1"
    params = []
    
    if department:
        sql += " AND e.department = ?"
        params.append(department)
    if status:
        sql += " AND e.status = ?"
        params.append(status)
    if search:
        sql += " AND (e.first_name LIKE ? OR e.last_name LIKE ? OR e.email LIKE ? OR e.employee_id LIKE ?)"
        wildcard = f"%{search}%"
        params.extend([wildcard, wildcard, wildcard, wildcard])
    if risk_level:
        if risk_level == "Critical":
            sql += " AND e.risk_score >= 80"
        elif risk_level == "High":
            sql += " AND e.risk_score >= 60 AND e.risk_score < 80"
        elif risk_level == "Medium":
            sql += " AND e.risk_score >= 30 AND e.risk_score < 60"
        elif risk_level == "Low":
            sql += " AND e.risk_score < 30"
            
    sql += " ORDER BY e.risk_score DESC, e.id ASC"
    employees = query_all(sql, tuple(params))
    
    # Format manager name and risk tier
    for e in employees:
        if e.get("manager_first"):
            e["manager_name"] = f"{e['manager_first']} {e['manager_last']}"
        else:
            e["manager_name"] = "None (Executive)"
            
        score = e["risk_score"]
        if score >= 80:
            e["risk_tier"] = "Critical"
        elif score >= 60:
            e["risk_tier"] = "High"
        elif score >= 30:
            e["risk_tier"] = "Medium"
        else:
            e["risk_tier"] = "Low"
            
    return jsonify({"employees": employees, "total": len(employees)})

@employees_bp.route("/<int:emp_id>", methods=["GET"])
@require_auth()
def get_employee(emp_id):
    emp = query_one("""
        SELECT e.*, m.first_name as manager_first, m.last_name as manager_last
        FROM employees e
        LEFT JOIN employees m ON e.manager_id = m.id
        WHERE e.id = ?
    """, (emp_id,))
    if not emp:
        return jsonify({"error": "Employee not found"}), 404
        
    emp["manager_name"] = f"{emp['manager_first']} {emp['manager_last']}" if emp.get("manager_first") else "None"
    
    # Assigned roles
    roles = query_all("""
        SELECT r.*, er.assigned_at, er.assigned_by
        FROM roles r
        JOIN employee_roles er ON r.id = er.role_id
        WHERE er.employee_id = ?
    """, (emp_id,))
    
    # Assigned permissions
    permissions = query_all("""
        SELECT DISTINCT p.*
        FROM permissions p
        JOIN role_permissions rp ON p.id = rp.permission_id
        JOIN employee_roles er ON rp.role_id = er.role_id
        WHERE er.employee_id = ?
    """, (emp_id,))
    
    # Application accounts
    apps = query_all("""
        SELECT eaa.*, a.name as app_name, a.criticality, a.category as app_category
        FROM employee_app_access eaa
        JOIN applications a ON eaa.app_id = a.id
        WHERE eaa.employee_id = ?
    """, (emp_id,))
    
    # Rule-based risk analysis
    risk_analysis = evaluate_employee_risk(emp_id)
    
    return jsonify({
        "employee": emp,
        "roles": roles,
        "permissions": permissions,
        "application_accounts": apps,
        "risk_analysis": risk_analysis
    })

@employees_bp.route("", methods=["POST"])
@require_auth()
def create_employee():
    data = request.get_json() or {}
    required = ["first_name", "last_name", "email", "department", "job_title"]
    for field in required:
        if not data.get(field):
            return jsonify({"error": f"Field '{field}' is required"}), 400
            
    # Check duplicate email
    if query_one("SELECT id FROM employees WHERE email = ?", (data["email"],)):
        return jsonify({"error": "An employee with this email already exists"}), 409
        
    emp_code = data.get("employee_id")
    if not emp_code:
        last = query_one("SELECT MAX(id) as max_id FROM employees")
        next_id = (last["max_id"] or 100) + 1
        emp_code = f"EMP{next_id:03d}"
        
    emp_id = execute_insert("""
        INSERT INTO employees (employee_id, first_name, last_name, email, department, job_title, manager_id, status, join_date, risk_score)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
    """, (
        emp_code,
        data["first_name"].strip(),
        data["last_name"].strip(),
        data["email"].strip().lower(),
        data["department"].strip(),
        data["job_title"].strip(),
        data.get("manager_id"),
        data.get("status", "Active"),
        data.get("join_date", "2026-11-24")
    ))
    
    log_audit(
        actor_id=request.current_user["username"],
        actor_name=request.current_user["username"],
        action="CREATE_EMPLOYEE",
        target_entity="Employee",
        target_id=emp_id,
        target_name=f"{data['first_name']} {data['last_name']}",
        details=f"Created identity {emp_code} in {data['department']}."
    )
    
    evaluate_all_risks()
    return jsonify({"success": True, "id": emp_id, "employee_id": emp_code}), 201

@employees_bp.route("/<int:emp_id>", methods=["PUT"])
@require_auth()
def update_employee(emp_id):
    emp = query_one("SELECT * FROM employees WHERE id = ?", (emp_id,))
    if not emp:
        return jsonify({"error": "Employee not found"}), 404
        
    data = request.get_json() or {}
    execute("""
        UPDATE employees 
        SET first_name = COALESCE(?, first_name),
            last_name = COALESCE(?, last_name),
            department = COALESCE(?, department),
            job_title = COALESCE(?, job_title),
            manager_id = COALESCE(?, manager_id),
            status = COALESCE(?, status),
            leave_date = COALESCE(?, leave_date),
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
    """, (
        data.get("first_name"),
        data.get("last_name"),
        data.get("department"),
        data.get("job_title"),
        data.get("manager_id"),
        data.get("status"),
        data.get("leave_date"),
        emp_id
    ))
    
    log_audit(
        actor_id=request.current_user["username"],
        actor_name=request.current_user["username"],
        action="UPDATE_EMPLOYEE",
        target_entity="Employee",
        target_id=emp_id,
        target_name=f"{emp['first_name']} {emp['last_name']}",
        details=f"Updated employee attributes."
    )
    
    evaluate_all_risks()
    return jsonify({"success": True, "message": "Employee updated successfully"})

@employees_bp.route("/<int:emp_id>/deactivate", methods=["POST"])
@require_auth()
def deactivate_employee(emp_id):
    emp = query_one("SELECT * FROM employees WHERE id = ?", (emp_id,))
    if not emp:
        return jsonify({"error": "Employee not found"}), 404
        
    execute("UPDATE employees SET status = 'Inactive', updated_at = CURRENT_TIMESTAMP WHERE id = ?", (emp_id,))
    
    log_audit(
        actor_id=request.current_user["username"],
        actor_name=request.current_user["username"],
        action="UPDATE_EMPLOYEE",
        target_entity="Employee",
        target_id=emp_id,
        target_name=f"{emp['first_name']} {emp['last_name']}",
        details="Deactivated employee identity."
    )
    
    evaluate_all_risks()
    return jsonify({"success": True, "message": "Employee marked Inactive"})
