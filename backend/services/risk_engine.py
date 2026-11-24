from datetime import datetime
from database import query_all, query_one, execute, execute_insert
from config import Config
from services.audit_service import log_audit

# Exact scoring rules as defined in specification:
# Inactive account: +20
# Excessive permissions: +25
# Privileged access: +30
# Conflicting permissions: +40
# Former employee account still active: +50

RISK_SCORING_RULES = {
    "FORMER_EMPLOYEE_ACTIVE": {
        "code": "RSK-05",
        "name": "Former employee account still active",
        "category": "Orphan",
        "points": 50,
        "severity": "Critical",
        "recommendation": "Execute immediate zero-trust de-provisioning and revoke all active application accounts."
    },
    "CONFLICTING_PERMISSIONS": {
        "code": "RSK-04",
        "name": "Conflicting permissions (Segregation of Duties)",
        "category": "SoD",
        "points": 40,
        "severity": "Critical",
        "recommendation": "Enforce Segregation of Duties policy. Revoke one of the mutually conflicting entitlements."
    },
    "PRIVILEGED_ACCESS": {
        "code": "RSK-03",
        "name": "Privileged access",
        "category": "Privileged",
        "points": 30,
        "severity": "High",
        "recommendation": "Review administrative access privileges, require Privileged Access Management (PAM) approval, or downgrade to standard user."
    },
    "EXCESSIVE_PERMISSIONS": {
        "code": "RSK-02",
        "name": "Excessive permissions",
        "category": "Excessive",
        "points": 25,
        "severity": "High",
        "recommendation": "Conduct access review to trim unnecessary privileges and align with department least-privilege baseline."
    },
    "INACTIVE_ACCOUNT": {
        "code": "RSK-01",
        "name": "Inactive account",
        "category": "Dormancy",
        "points": 20,
        "severity": "Medium",
        "recommendation": "Investigate dormant account activity. Deactivate account or flag for certification sign-off."
    }
}

def determine_risk_tier(score):
    if score >= 80:
        return "Critical"
    elif score >= 60:
        return "High"
    elif score >= 30:
        return "Medium"
    return "Low"

def evaluate_employee_risk(employee_id):
    """
    Evaluates risk for a single employee using the 5 core security conditions:
    1. Former employee account still active (+50)
    2. Conflicting permissions / SoD (+40)
    3. Privileged access (+30)
    4. Excessive permissions (+25)
    5. Inactive account (+20)
    """
    emp = query_one("SELECT * FROM employees WHERE id = ?", (employee_id,))
    if not emp:
        return None
        
    emp_id = emp["id"]
    detected_issues = []
    total_points = 0
    
    # 1. Fetch active application accounts
    apps = query_all("""
        SELECT eaa.*, a.name as app_name, a.criticality, a.category as app_category
        FROM employee_app_access eaa
        JOIN applications a ON eaa.app_id = a.id
        WHERE eaa.employee_id = ? AND eaa.status = 'Active'
    """, (emp_id,))
    
    # 2. Fetch distinct active permissions
    permissions = query_all("""
        SELECT DISTINCT p.id, p.name, p.code, p.risk_level, p.category
        FROM permissions p
        JOIN role_permissions rp ON p.id = rp.permission_id
        JOIN employee_roles er ON rp.role_id = er.role_id
        WHERE er.employee_id = ?
    """, (emp_id,))
    perm_codes = {p["code"] for p in permissions}
    
    # 3. Fetch active SoD rules
    sod_rules = query_all("SELECT * FROM risk_rules WHERE is_active = 1 AND category = 'SoD'")

    # -------------------------------------------------------------
    # CONDITION 5: Former employee account still active (+50 points)
    # -------------------------------------------------------------
    if emp["status"] in ("Terminated", "Suspended") and len(apps) > 0:
        rule = RISK_SCORING_RULES["FORMER_EMPLOYEE_ACTIVE"]
        app_names = [a["app_name"] for a in apps]
        total_points += rule["points"]
        detected_issues.append({
            "condition": "Former employee account still active",
            "code": rule["code"],
            "points": rule["points"],
            "severity": rule["severity"],
            "details": f"Identity is marked as '{emp['status']}' but retains active access in: {', '.join(app_names)}.",
            "recommendation": rule["recommendation"]
        })

    # -------------------------------------------------------------
    # CONDITION 4: Conflicting permissions / SoD (+40 points)
    # -------------------------------------------------------------
    for rule in sod_rules:
        code_a = rule["conflicting_permission_a"]
        code_b = rule["conflicting_permission_b"]
        if code_a in perm_codes and code_b in perm_codes:
            r_spec = RISK_SCORING_RULES["CONFLICTING_PERMISSIONS"]
            total_points += r_spec["points"]
            detected_issues.append({
                "condition": f"Conflicting permissions: {rule['name']}",
                "code": r_spec["code"],
                "points": r_spec["points"],
                "severity": r_spec["severity"],
                "details": f"Possesses toxic combination '{code_a}' + '{code_b}'. Violates {rule['name']} ({rule['description']}).",
                "recommendation": r_spec["recommendation"],
                "conflicting_pair": [code_a, code_b]
            })
            break

    # -------------------------------------------------------------
    # CONDITION 3: Privileged access (+30 points)
    # -------------------------------------------------------------
    has_privileged = False
    privileged_details = []
    for app in apps:
        if app["access_level"] in ("Admin", "Superuser") or (app["criticality"] == "Critical" and app["access_level"] != "Read-Only"):
            has_privileged = True
            privileged_details.append(f"{app['app_name']} ({app['access_level']})")
            
    critical_perms = [p for p in permissions if p["risk_level"] == "Critical"]
    if critical_perms:
        has_privileged = True
        privileged_details.extend([f"Perm: {p['name']}" for p in critical_perms])
        
    if has_privileged:
        rule = RISK_SCORING_RULES["PRIVILEGED_ACCESS"]
        total_points += rule["points"]
        detected_issues.append({
            "condition": "Privileged access",
            "code": rule["code"],
            "points": rule["points"],
            "severity": rule["severity"],
            "details": f"Elevated entitlements detected: {', '.join(privileged_details[:3])}.",
            "recommendation": rule["recommendation"]
        })

    # -------------------------------------------------------------
    # CONDITION 2: Excessive permissions (+25 points)
    # -------------------------------------------------------------
    threshold = Config.EXCESSIVE_PERMISSIONS_THRESHOLD
    if len(permissions) >= threshold:
        rule = RISK_SCORING_RULES["EXCESSIVE_PERMISSIONS"]
        total_points += rule["points"]
        detected_issues.append({
            "condition": "Excessive permissions",
            "code": rule["code"],
            "points": rule["points"],
            "severity": rule["severity"],
            "details": f"Holds {len(permissions)} entitlements, exceeding recommended baseline threshold ({threshold}).",
            "recommendation": rule["recommendation"]
        })

    # -------------------------------------------------------------
    # CONDITION 1: Inactive account (+20 points)
    # -------------------------------------------------------------
    now = datetime.now()
    is_inactive = False
    inactive_reasons = []
    
    if emp["status"] == "Inactive":
        is_inactive = True
        inactive_reasons.append("Employee profile marked as Inactive")
        
    if emp.get("last_login"):
        try:
            last_login_dt = datetime.fromisoformat(emp["last_login"])
            days = (now - last_login_dt).days
            if days >= Config.INACTIVE_ACCOUNT_DAYS_THRESHOLD:
                is_inactive = True
                inactive_reasons.append(f"No identity login for {days} days")
        except Exception:
            pass
            
    for app in apps:
        if app.get("last_used"):
            try:
                last_used_dt = datetime.fromisoformat(app["last_used"])
                days = (now - last_used_dt).days
                if days >= Config.INACTIVE_ACCOUNT_DAYS_THRESHOLD:
                    is_inactive = True
                    inactive_reasons.append(f"{app['app_name']} unused for {days} days")
                    break
            except Exception:
                pass
                
    if is_inactive:
        rule = RISK_SCORING_RULES["INACTIVE_ACCOUNT"]
        total_points += rule["points"]
        detected_issues.append({
            "condition": "Inactive account",
            "code": rule["code"],
            "points": rule["points"],
            "severity": rule["severity"],
            "details": "; ".join(inactive_reasons),
            "recommendation": rule["recommendation"]
        })

    final_score = min(100, total_points)
    tier = determine_risk_tier(final_score)
    
    if final_score >= 80:
        recommended_action = "Critical risk: Execute immediate remediation and access revocation."
    elif final_score >= 60:
        recommended_action = "Review access privileges and investigate account activity."
    elif final_score >= 30:
        recommended_action = "Schedule quarterly access review and audit dormant application accounts."
    else:
        recommended_action = "Permissions comply with standard departmental baseline."

    return {
        "employee_id": emp["id"],
        "employee_code": emp["employee_id"],
        "name": f"{emp['first_name']} {emp['last_name']}",
        "department": emp["department"],
        "job_title": emp["job_title"],
        "status": emp["status"],
        "risk_score": final_score,
        "risk_tier": tier,
        "raw_points": total_points,
        "detected_issues": detected_issues,
        "recommended_action": recommended_action,
        "entitlement_count": len(permissions),
        "app_count": len(apps)
    }

def evaluate_all_risks():
    """
    Scans all employees and updates risk_score in 'employees'
    and populates the 'risk_assessments' table.
    """
    employees = query_all("SELECT id FROM employees")
    execute("DELETE FROM risk_assessments WHERE status = 'Open'")
    
    summary = {
        "scanned": len(employees),
        "critical_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "total_assessments": 0
    }
    
    for emp_rec in employees:
        analysis = evaluate_employee_risk(emp_rec["id"])
        if not analysis:
            continue
            
        execute("UPDATE employees SET risk_score = ? WHERE id = ?", (analysis["risk_score"], emp_rec["id"]))
        
        tier = analysis["risk_tier"]
        if tier == "Critical":
            summary["critical_count"] += 1
        elif tier == "High":
            summary["high_count"] += 1
        elif tier == "Medium":
            summary["medium_count"] += 1
        else:
            summary["low_count"] += 1
            
        for issue in analysis["detected_issues"]:
            summary["total_assessments"] += 1
            execute_insert("""
                INSERT INTO risk_assessments (
                    employee_id, risk_score, risk_tier, condition_name, condition_code,
                    points, severity, details, recommended_action, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open')
            """, (
                emp_rec["id"],
                analysis["risk_score"],
                tier,
                issue["condition"],
                issue["code"],
                issue["points"],
                issue["severity"],
                issue["details"],
                issue["recommendation"]
            ))
            
    return summary

def remediate_finding(assessment_id, actor_name="Security Admin"):
    """
    Remediate a specific risk assessment entry.
    """
    assessment = query_one("SELECT * FROM risk_assessments WHERE id = ?", (assessment_id,))
    if not assessment:
        return {"success": False, "error": "Risk assessment not found"}
        
    emp_id = assessment["employee_id"]
    emp = query_one("SELECT * FROM employees WHERE id = ?", (emp_id,))
    now_str = datetime.now().isoformat()
    
    execute("""
        UPDATE risk_assessments 
        SET status = 'Remediated', remediated_at = ?, remediated_by = ? 
        WHERE id = ?
    """, (now_str, actor_name, assessment_id))
    
    log_audit(
        actor_id=actor_name,
        actor_name=actor_name,
        action="SOD_REMEDIATED",
        target_entity="RiskAssessment",
        target_id=assessment_id,
        target_name=assessment["condition_name"],
        details=f"Remediated '{assessment['condition_name']}' for {emp['first_name']} {emp['last_name']} ({emp['employee_id']})"
    )
    
    evaluate_all_risks()
    return {"success": True, "message": "Risk successfully remediated and cleared"}
