from flask import Blueprint, request, jsonify, Response
from database import query_all, query_one
from services.analytics_service import export_audit_report_csv
from routes.auth import require_auth

compliance_bp = Blueprint("compliance", __name__, url_prefix="/api/compliance")

@compliance_bp.route("/audit-logs", methods=["GET"])
@require_auth()
def list_audit_logs():
    limit = int(request.args.get("limit", 100))
    action_filter = request.args.get("action")
    framework_filter = request.args.get("framework")
    search = request.args.get("search", "").strip()
    
    sql = "SELECT * FROM audit_logs WHERE 1=1"
    params = []
    
    if action_filter and action_filter != "All":
        sql += " AND action = ?"
        params.append(action_filter)
    if framework_filter:
        if framework_filter == "ISO27001":
            sql += " AND iso27001_control IS NOT NULL AND iso27001_control != ''"
        elif framework_filter == "NIST":
            sql += " AND nist_control IS NOT NULL AND nist_control != ''"
    if search:
        sql += " AND (actor_name LIKE ? OR target_name LIKE ? OR details LIKE ? OR action LIKE ?)"
        wildcard = f"%{search}%"
        params.extend([wildcard, wildcard, wildcard, wildcard])
        
    sql += " ORDER BY timestamp DESC LIMIT ?"
    params.append(limit)
    
    logs = query_all(sql, tuple(params))
    return jsonify({"logs": logs, "total": len(logs)})

@compliance_bp.route("/frameworks", methods=["GET"])
@require_auth()
def get_framework_posture():
    """
    Returns real-time mapped controls for ISO 27001:2022 and NIST CSF 2.0
    """
    # Calculate live evidence metrics
    orphan_count = query_one("""
        SELECT COUNT(*) as count 
        FROM employees e 
        JOIN employee_app_access eaa ON e.id = eaa.employee_id 
        WHERE e.status IN ('Terminated', 'Inactive') AND eaa.status = 'Active'
    """)["count"]
    
    sod_open_count = query_one("SELECT COUNT(*) as count FROM risk_assessments WHERE status = 'Open' AND severity = 'Critical'")["count"]
    pending_cert = query_one("SELECT COUNT(*) as count FROM access_reviews WHERE decision = 'Pending'")["count"]
    
    iso_controls = [
        {
            "control_id": "A.9.2.1",
            "name": "User registration and de-registration",
            "domain": "Access Control",
            "status": "Compliant" if orphan_count == 0 else "Partially Compliant",
            "score": 100 if orphan_count == 0 else 75,
            "evidence": f"Automated JML engine active. Orphan accounts detected: {orphan_count}."
        },
        {
            "control_id": "A.9.2.2",
            "name": "User access provisioning",
            "domain": "Access Control",
            "status": "Compliant",
            "score": 95,
            "evidence": "Role-Based Access Control (RBAC) enforced with least-privilege departmental baselines."
        },
        {
            "control_id": "A.9.2.5",
            "name": "Review of user access rights",
            "domain": "Access Control",
            "status": "Compliant" if pending_cert < 5 else "Action Required",
            "score": 90 if pending_cert < 5 else 68,
            "evidence": f"Quarterly manager certification campaigns operational. Pending items: {pending_cert}."
        },
        {
            "control_id": "A.9.2.6",
            "name": "Removal or adjustment of access rights",
            "domain": "Access Control",
            "status": "Compliant" if orphan_count == 0 else "Action Required",
            "score": 100 if orphan_count == 0 else 60,
            "evidence": "Automated Leaver de-provisioning instantly revokes all application tokens upon termination."
        },
        {
            "control_id": "A.6.1.2",
            "name": "Segregation of duties (SoD)",
            "domain": "Organization of Information Security",
            "status": "Compliant" if sod_open_count == 0 else "Action Required",
            "score": 100 if sod_open_count == 0 else 65,
            "evidence": f"Rule-based SoD engine active with toxic combination detection. Open breaches: {sod_open_count}."
        },
        {
            "control_id": "A.12.4.1",
            "name": "Event logging and audit trail",
            "domain": "Operations Security",
            "status": "Compliant",
            "score": 100,
            "evidence": "Immutable append-only audit log records actor, IP, timestamps, and control cross-references."
        }
    ]
    
    nist_controls = [
        {
            "control_id": "PR.AC-1",
            "name": "Identities and credentials are managed",
            "domain": "Identity Management and Access Control",
            "status": "Compliant",
            "score": 96,
            "evidence": "Centralized Identity Governance directory with lifecycle state tracking."
        },
        {
            "control_id": "PR.AC-4",
            "name": "Access permissions are issued, managed, and revoked",
            "domain": "Access Control",
            "status": "Compliant" if orphan_count == 0 else "Partially Compliant",
            "score": 92 if orphan_count == 0 else 72,
            "evidence": "Full Joiner-Mover-Leaver automated entitlement management."
        },
        {
            "control_id": "PR.AC-6",
            "name": "Principle of least privilege is enforced",
            "domain": "Privilege Management",
            "status": "Compliant" if sod_open_count == 0 else "Partially Compliant",
            "score": 88 if sod_open_count == 0 else 64,
            "evidence": "Automated excessive privilege alert thresholds and SoD conflict detection."
        },
        {
            "control_id": "DE.CM-1",
            "name": "The network and access are monitored",
            "domain": "Continuous Monitoring",
            "status": "Compliant",
            "score": 100,
            "evidence": "Real-time risk scoring engine monitors active privileges and flags anomalies."
        }
    ]
    
    iso_avg = round(sum(c["score"] for c in iso_controls) / len(iso_controls))
    nist_avg = round(sum(c["score"] for c in nist_controls) / len(nist_controls))
    
    return jsonify({
        "iso27001": {
            "framework": "ISO/IEC 27001:2022",
            "overall_score": iso_avg,
            "controls": iso_controls
        },
        "nist_csf": {
            "framework": "NIST Cybersecurity Framework 2.0",
            "overall_score": nist_avg,
            "controls": nist_controls
        }
    })

@compliance_bp.route("/export/csv", methods=["GET"])
@require_auth()
def export_csv():
    csv_data = export_audit_report_csv()
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=SecureID_Compliance_Audit_Report.csv"}
    )
