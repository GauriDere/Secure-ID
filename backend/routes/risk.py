from flask import Blueprint, request, jsonify
from database import query_all, query_one
from services.risk_engine import evaluate_all_risks, evaluate_employee_risk, remediate_finding
from routes.auth import require_auth

risk_bp = Blueprint("risk", __name__, url_prefix="/api/risk")

@risk_bp.route("/scan", methods=["POST"])
@require_auth()
def trigger_scan():
    """
    Executes a comprehensive enterprise-wide risk detection scan.
    """
    summary = evaluate_all_risks()
    return jsonify({"success": True, "summary": summary})

@risk_bp.route("/findings", methods=["GET"])
@require_auth()
def list_findings():
    severity = request.args.get("severity")
    status = request.args.get("status", "Open")
    
    sql = """
        SELECT ra.*, e.employee_id as emp_code, e.first_name, e.last_name, e.department, e.job_title
        FROM risk_assessments ra
        JOIN employees e ON ra.employee_id = e.id
        WHERE 1=1
    """
    params = []
    if status and status != "All":
        sql += " AND ra.status = ?"
        params.append(status)
    if severity and severity != "All":
        sql += " AND ra.severity = ?"
        params.append(severity)
        
    sql += " ORDER BY CASE ra.severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END, ra.created_at DESC"
    assessments = query_all(sql, tuple(params))
    return jsonify({"findings": assessments, "total": len(assessments)})

@risk_bp.route("/employee/<int:emp_id>", methods=["GET"])
@require_auth()
def get_employee_risk_analysis(emp_id):
    """
    Returns the exact rule-based risk analysis for a specific employee.
    Output format matches the specification:
    - Employee: EMP102
    - Risk tier: High risk
    - 70/100
    - Detected issues:
      - Excessive permissions: +25
      - Privileged access: +30
      - Inactive account: +20
    - Recommended action: Review access privileges and investigate account activity.
    """
    analysis = evaluate_employee_risk(emp_id)
    if not analysis:
        return jsonify({"error": "Employee not found"}), 404
    return jsonify(analysis)

@risk_bp.route("/rules", methods=["GET"])
@require_auth()
def list_rules():
    rules = query_all("SELECT * FROM risk_rules ORDER BY category ASC, severity DESC")
    return jsonify({"rules": rules})

@risk_bp.route("/remediate/<int:finding_id>", methods=["POST"])
@require_auth()
def remediate(finding_id):
    actor = request.current_user["username"]
    res = remediate_finding(finding_id, actor_name=actor)
    return jsonify(res)
