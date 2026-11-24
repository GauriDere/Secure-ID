from flask import Blueprint, jsonify
from services.analytics_service import get_dashboard_metrics
from database import query_all
from routes.auth import require_auth

dashboard_bp = Blueprint("dashboard", __name__, url_prefix="/api/dashboard")

@dashboard_bp.route("/stats", methods=["GET"])
@require_auth()
def get_stats():
    metrics = get_dashboard_metrics()
    
    # Recent audit events for live feed
    recent_logs = query_all("""
        SELECT * FROM audit_logs 
        ORDER BY timestamp DESC 
        LIMIT 8
    """)
    metrics["recent_audit_logs"] = recent_logs
    
    # Recent pending requests
    pending_reqs = query_all("""
        SELECT ar.*, e.first_name, e.last_name, e.employee_id as emp_code
        FROM access_requests ar
        JOIN employees e ON ar.employee_id = e.id
        WHERE ar.status = 'Pending'
        ORDER BY ar.created_at DESC
        LIMIT 5
    """)
    metrics["pending_requests"] = pending_reqs
    
    return jsonify(metrics)
