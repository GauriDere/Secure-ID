from flask import Blueprint, request, jsonify
from database import query_all
from services.jml_engine import execute_joiner, execute_mover, execute_leaver
from routes.auth import require_auth

jml_bp = Blueprint("jml", __name__, url_prefix="/api/jml")

@jml_bp.route("/joiner", methods=["POST"])
@require_auth()
def run_joiner():
    data = request.get_json() or {}
    actor = request.current_user["username"]
    res = execute_joiner(data, initiated_by=actor)
    return jsonify(res), (201 if res.get("success") else 400)

@jml_bp.route("/mover", methods=["POST"])
@require_auth()
def run_mover():
    data = request.get_json() or {}
    emp_id = data.get("employee_id")
    new_dept = data.get("new_department")
    new_title = data.get("new_job_title")
    revoke_old = data.get("revoke_old_access", True)
    actor = request.current_user["username"]
    
    if not emp_id or not new_dept or not new_title:
        return jsonify({"error": "employee_id, new_department, and new_job_title required"}), 400
        
    res = execute_mover(
        employee_id=emp_id,
        new_department=new_dept,
        new_job_title=new_title,
        new_manager_id=data.get("new_manager_id"),
        revoke_old_access=revoke_old,
        initiated_by=actor
    )
    return jsonify(res), (200 if res.get("success") else 400)

@jml_bp.route("/leaver", methods=["POST"])
@require_auth()
def run_leaver():
    data = request.get_json() or {}
    emp_id = data.get("employee_id")
    leave_date = data.get("leave_date")
    reason = data.get("reason", "Resignation")
    actor = request.current_user["username"]
    
    if not emp_id:
        return jsonify({"error": "employee_id is required"}), 400
        
    res = execute_leaver(employee_id=emp_id, leave_date=leave_date, reason=reason, initiated_by=actor)
    return jsonify(res), (200 if res.get("success") else 400)

@jml_bp.route("/history", methods=["GET"])
@require_auth()
def list_history():
    history = query_all("""
        SELECT j.*, e.employee_id as emp_code, e.first_name, e.last_name, e.email
        FROM jml_workflows j
        JOIN employees e ON j.employee_id = e.id
        ORDER BY j.created_at DESC
        LIMIT 50
    """)
    return jsonify({"history": history})
