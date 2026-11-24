import io
import csv
from database import query_all, query_one
from services.risk_engine import evaluate_employee_risk

def get_dashboard_metrics():
    """
    Returns aggregated metrics for the Security Risk Dashboard:
    - Total employees and active accounts
    - High-risk accounts
    - Pending access reviews
    - Revoked permissions
    - Compliance status (ISO 27001 & NIST score)
    - Risk severity distribution
    - Department risk breakdown
    """
    # 1. Total & active employees
    total_emp = query_one("SELECT COUNT(*) as count FROM employees")["count"]
    active_emp = query_one("SELECT COUNT(*) as count FROM employees WHERE status = 'Active'")["count"]
    
    # 2. Total active app accounts
    total_app_accounts = query_one("SELECT COUNT(*) as count FROM employee_app_access WHERE status = 'Active'")["count"]
    revoked_app_accounts = query_one("SELECT COUNT(*) as count FROM employee_app_access WHERE status = 'Revoked'")["count"]
    
    # 3. High-risk accounts (score >= 60)
    high_risk_emp = query_one("SELECT COUNT(*) as count FROM employees WHERE risk_score >= 60")["count"]
    critical_risk_emp = query_one("SELECT COUNT(*) as count FROM employees WHERE risk_score >= 80")["count"]
    
    # 4. Pending access reviews (Table #8: access_reviews)
    pending_certifications = query_one("SELECT COUNT(*) as count FROM access_reviews WHERE decision = 'Pending'")["count"]
    
    # 5. Open risk assessments (Table #9: risk_assessments)
    open_findings = query_one("SELECT COUNT(*) as count FROM risk_assessments WHERE status = 'Open'")["count"]
    
    # 6. Risk severity distribution
    severity_counts = {
        "Critical": query_one("SELECT COUNT(*) as count FROM employees WHERE risk_score >= 80")["count"],
        "High": query_one("SELECT COUNT(*) as count FROM employees WHERE risk_score >= 60 AND risk_score < 80")["count"],
        "Medium": query_one("SELECT COUNT(*) as count FROM employees WHERE risk_score >= 30 AND risk_score < 60")["count"],
        "Low": query_one("SELECT COUNT(*) as count FROM employees WHERE risk_score < 30")["count"]
    }
    
    # 7. Department risk breakdown
    dept_stats = query_all("""
        SELECT department, COUNT(*) as count, AVG(risk_score) as avg_risk,
               SUM(CASE WHEN risk_score >= 60 THEN 1 ELSE 0 END) as high_risk_count
        FROM employees
        GROUP BY department
    """)
    for d in dept_stats:
        d["avg_risk"] = round(d["avg_risk"] or 0, 1)
        
    # 8. Top 5 highest risk employees
    top_risky = query_all("""
        SELECT id, employee_id, first_name, last_name, department, job_title, status, risk_score
        FROM employees
        ORDER BY risk_score DESC
        LIMIT 5
    """)
    
    # 9. Compliance score calculation
    penalty = (critical_risk_emp * 8) + (pending_certifications * 2) + (open_findings * 3)
    compliance_score = max(55, min(100, 100 - penalty))
    
    return {
        "total_employees": total_emp,
        "active_employees": active_emp,
        "total_active_accounts": total_app_accounts,
        "revoked_permissions": revoked_app_accounts,
        "high_risk_accounts": high_risk_emp,
        "critical_risk_accounts": critical_risk_emp,
        "pending_access_reviews": pending_certifications,
        "open_risk_findings": open_findings,
        "compliance_score": compliance_score,
        "severity_distribution": severity_counts,
        "department_risk": dept_stats,
        "top_risky_employees": top_risky
    }

def export_audit_report_csv():
    """
    Generates a full audit & risk compliance report in CSV format.
    """
    output = io.StringIO()
    writer = csv.writer(output)
    
    writer.writerow(["Employee ID", "Full Name", "Department", "Job Title", "Status", "Risk Score", "Risk Tier", "Detected Issues", "Recommended Action"])
    
    employees = query_all("SELECT id FROM employees ORDER BY risk_score DESC")
    for emp in employees:
        analysis = evaluate_employee_risk(emp["id"])
        if analysis:
            issues_str = "; ".join([f"{i['condition']} (+{i['points']})" for i in analysis["detected_issues"]])
            writer.writerow([
                analysis["employee_code"],
                analysis["name"],
                analysis["department"],
                analysis["job_title"],
                analysis["status"],
                analysis["risk_score"],
                analysis["risk_tier"],
                issues_str or "None",
                analysis["recommended_action"]
            ])
            
    return output.getvalue()
