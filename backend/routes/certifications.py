from datetime import datetime
from flask import Blueprint, request, jsonify
from database import query_all, query_one, execute, execute_insert
from services.audit_service import log_audit
from services.risk_engine import evaluate_all_risks
from routes.auth import require_auth

certifications_bp = Blueprint("certifications", __name__, url_prefix="/api/certifications")

@certifications_bp.route("/campaigns", methods=["GET"])
@require_auth()
def list_campaigns():
    campaigns = query_all("""
        SELECT campaign_name,
               COUNT(id) as total_items,
               SUM(CASE WHEN decision != 'Pending' THEN 1 ELSE 0 END) as reviewed_items,
               SUM(CASE WHEN decision = 'Approved' THEN 1 ELSE 0 END) as approved_items,
               SUM(CASE WHEN decision = 'Revoked' THEN 1 ELSE 0 END) as revoked_items,
               MIN(created_at) as created_at
        FROM access_reviews
        GROUP BY campaign_name
        ORDER BY created_at DESC
    """)
    for c in campaigns:
        total = c["total_items"] or 0
        reviewed = c["reviewed_items"] or 0
        c["progress_percent"] = round((reviewed / total * 100) if total > 0 else 0)
    return jsonify({"campaigns": campaigns})

@certifications_bp.route("/reviews", methods=["GET"])
@require_auth()
def list_reviews():
    campaign = request.args.get("campaign")
    decision_filter = request.args.get("decision")
    
    sql = """
        SELECT ar.*,
               e.employee_id as emp_code, e.first_name, e.last_name, e.department, e.job_title, e.risk_score,
               eaa.access_level, eaa.last_used
        FROM access_reviews ar
        JOIN employees e ON ar.employee_id = e.id
        LEFT JOIN employee_app_access eaa ON ar.app_access_id = eaa.id
        WHERE 1=1
    """
    params = []
    if campaign:
        sql += " AND ar.campaign_name = ?"
        params.append(campaign)
    if decision_filter and decision_filter != "All":
        sql += " AND ar.decision = ?"
        params.append(decision_filter)
        
    sql += " ORDER BY e.risk_score DESC, ar.id ASC"
    items = query_all(sql, tuple(params))
    return jsonify({"reviews": items, "total": len(items)})

@certifications_bp.route("/reviews/<int:review_id>/decide", methods=["POST"])
@require_auth()
def decide_review(review_id):
    """
    Manager approves or revokes an access review item.
    If Revoked: automatically revokes the application access and logs audit trail.
    """
    data = request.get_json() or {}
    decision = data.get("decision") # "Approved" or "Revoked"
    reason = data.get("reason", "").strip()
    
    if decision not in ("Approved", "Revoked"):
        return jsonify({"error": "Decision must be 'Approved' or 'Revoked'"}), 400
        
    item = query_one("""
        SELECT ar.*, e.first_name, e.last_name, e.employee_id as emp_code
        FROM access_reviews ar
        JOIN employees e ON ar.employee_id = e.id
        WHERE ar.id = ?
    """, (review_id,))
    if not item:
        return jsonify({"error": "Review item not found"}), 404
        
    actor = request.current_user["username"]
    now_str = datetime.now().isoformat()
    
    # 1. Update review record
    execute("""
        UPDATE access_reviews
        SET decision = ?, decision_reason = ?, decided_at = ?, reviewer_name = ?
        WHERE id = ?
    """, (decision, reason, now_str, actor, review_id))
    
    # 2. If decision is Revoked, immediately revoke the entitlement
    revoked_target = item["item_name"]
    if decision == "Revoked":
        if item.get("app_access_id"):
            execute("UPDATE employee_app_access SET status = 'Revoked' WHERE id = ?", (item["app_access_id"],))
        elif item.get("role_id"):
            execute("DELETE FROM employee_roles WHERE employee_id = ? AND role_id = ?", (item["employee_id"], item["role_id"]))
            
    # 3. Log Audit
    action_type = "CERTIFY_APPROVE" if decision == "Approved" else "CERTIFY_REVOKE"
    log_audit(
        actor_id=actor,
        actor_name=actor,
        action=action_type,
        target_entity="AccessReview",
        target_id=review_id,
        target_name=f"{item['first_name']} {item['last_name']} ({item['emp_code']})",
        details=f"Certification decision: {decision}. Reason: {reason or 'Periodic entitlement review'}. Item: {revoked_target}."
    )
    
    evaluate_all_risks()
    return jsonify({"success": True, "decision": decision, "message": f"Access review item has been {decision}"})

@certifications_bp.route("/campaigns/batch", methods=["POST"])
@require_auth()
def batch_decide():
    """
    Batch approves all pending items in a campaign
    """
    data = request.get_json() or {}
    campaign_name = data.get("campaign_name", "Q4 2026 Privileged Access Review")
    actor = request.current_user["username"]
    
    pending = query_all("SELECT id FROM access_reviews WHERE campaign_name = ? AND decision = 'Pending'", (campaign_name,))
    now_str = datetime.now().isoformat()
    
    execute("""
        UPDATE access_reviews
        SET decision = 'Approved', decision_reason = 'Batch approved by Manager', decided_at = ?, reviewer_name = ?
        WHERE campaign_name = ? AND decision = 'Pending'
    """, (now_str, actor, campaign_name))
    
    log_audit(
        actor_id=actor,
        actor_name=actor,
        action="CERTIFY_APPROVE",
        target_entity="AccessReview",
        target_id=campaign_name,
        target_name=campaign_name,
        details=f"Batch approved {len(pending)} pending certification items."
    )
    
    evaluate_all_risks()
    return jsonify({"success": True, "count": len(pending)})
