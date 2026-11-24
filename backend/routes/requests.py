from datetime import datetime
from flask import Blueprint, request, jsonify
from database import query_all, query_one, execute, execute_insert
from services.audit_service import log_audit
from services.risk_engine import evaluate_all_risks
from routes.auth import require_auth

requests_bp = Blueprint("requests", __name__, url_prefix="/api/requests")

@requests_bp.route("", methods=["GET"])
@require_auth()
def list_requests():
    status = request.args.get("status")
    sql = """
        SELECT ar.*, e.employee_id as emp_code, e.first_name, e.last_name, e.department, e.job_title
        FROM access_requests ar
        JOIN employees e ON ar.employee_id = e.id
        WHERE 1=1
    """
    params = []
    if status and status != "All":
        sql += " AND ar.status = ?"
        params.append(status)
        
    sql += " ORDER BY ar.created_at DESC"
    requests_list = query_all(sql, tuple(params))
    return jsonify({"requests": requests_list, "total": len(requests_list)})

@requests_bp.route("", methods=["POST"])
@require_auth()
def create_request():
    data = request.get_json() or {}
    emp_id = data.get("employee_id")
    request_type = data.get("request_type") # "Role" or "Application"
    target_id = data.get("target_id")
    target_name = data.get("target_name")
    justification = data.get("justification", "").strip()
    access_level = data.get("access_level", "Read-Write")
    
    if not emp_id or not target_name or not justification:
        return jsonify({"error": "employee_id, target_name, and justification are required"}), 400
        
    emp = query_one("SELECT * FROM employees WHERE id = ?", (emp_id,))
    if not emp:
        return jsonify({"error": "Employee not found"}), 404
        
    actor = request.current_user["username"]
    
    req_id = execute_insert("""
        INSERT INTO access_requests (
            employee_id, request_type, target_id, target_name, access_level,
            justification, status, requested_by
        ) VALUES (?, ?, ?, ?, ?, ?, 'Pending', ?)
    """, (emp_id, request_type, target_id or 1, target_name, access_level, justification, actor))
    
    log_audit(
        actor_id=actor,
        actor_name=actor,
        action="ACCESS_REQUEST",
        target_entity="AccessRequest",
        target_id=req_id,
        target_name=f"{emp['first_name']} {emp['last_name']} -> {target_name}",
        details=f"Access request submitted for {target_name}. Justification: {justification}"
    )
    
    return jsonify({"success": True, "request_id": req_id, "message": "Access request submitted"}), 201

@requests_bp.route("/<int:req_id>/decide", methods=["POST"])
@require_auth()
def decide_request(req_id):
    data = request.get_json() or {}
    decision = data.get("decision") # "Approved" or "Rejected"
    comments = data.get("comments", "").strip()
    
    if decision not in ("Approved", "Rejected"):
        return jsonify({"error": "Decision must be 'Approved' or 'Rejected'"}), 400
        
    req_item = query_one("""
        SELECT ar.*, e.first_name, e.last_name, e.email, e.employee_id as emp_code
        FROM access_requests ar
        JOIN employees e ON ar.employee_id = e.id
        WHERE ar.id = ?
    """, (req_id,))
    if not req_item:
        return jsonify({"error": "Access request not found"}), 404
        
    actor = request.current_user["username"]
    now_str = datetime.now().isoformat()
    
    execute("""
        UPDATE access_requests
        SET status = ?, reviewed_by = ?, reviewed_at = ?, review_comments = ?
        WHERE id = ?
    """, (decision, actor, now_str, comments, req_id))
    
    # If Approved, provision the entitlement!
    if decision == "Approved":
        emp_id = req_item["employee_id"]
        if req_item["request_type"] == "Role":
            execute_insert("""
                INSERT OR IGNORE INTO employee_roles (employee_id, role_id, assigned_by)
                VALUES (?, ?, ?)
            """, (emp_id, req_item["target_id"], f"Request Approval #{req_id}"))
        elif req_item["request_type"] == "Application":
            acct_name = f"{req_item['email'].split('@')[0]}@{req_item['target_name'].lower().replace(' ', '')}.corp"
            execute_insert("""
                INSERT OR REPLACE INTO employee_app_access (employee_id, app_id, account_name, access_level, status, granted_by, granted_at, last_used)
                VALUES (?, ?, ?, ?, 'Active', ?, ?, ?)
            """, (emp_id, req_item["target_id"], acct_name, req_item["access_level"], f"Request Approval #{req_id}", now_str, now_str))
            
    log_audit(
        actor_id=actor,
        actor_name=actor,
        action=f"ACCESS_REQUEST_{decision.upper()}",
        target_entity="AccessRequest",
        target_id=req_id,
        target_name=f"{req_item['first_name']} {req_item['last_name']} ({req_item['emp_code']})",
        details=f"Access request {decision}. Target: {req_item['target_name']}. Comments: {comments}"
    )
    
    evaluate_all_risks()
    return jsonify({"success": True, "status": decision, "message": f"Request has been {decision}"})
