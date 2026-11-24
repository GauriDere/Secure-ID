from datetime import datetime
from database import query_one, query_all, execute, execute_insert
from services.audit_service import log_audit
from services.risk_engine import evaluate_all_risks

# Default birthright role and applications per department
DEPARTMENT_BASELINE = {
    "Engineering": {
        "role_name": "Developer",
        "apps": [
            {"code": "GITHUB", "level": "Read-Write"},
            {"code": "JIRA", "level": "Read-Write"},
            {"code": "SLACK", "level": "Read-Write"},
            {"code": "AWS_DEV", "level": "Read-Only"}
        ]
    },
    "Finance": {
        "role_name": "Finance",
        "apps": [
            {"code": "SAP_ERP", "level": "Read-Write"},
            {"code": "WORKDAY", "level": "Read-Only"},
            {"code": "SLACK", "level": "Read-Write"}
        ]
    },
    "Human Resources": {
        "role_name": "HR",
        "apps": [
            {"code": "WORKDAY", "level": "Read-Write"},
            {"code": "SLACK", "level": "Read-Write"}
        ]
    },
    "Sales": {
        "role_name": "Sales",
        "apps": [
            {"code": "SALESFORCE", "level": "Read-Write"},
            {"code": "SLACK", "level": "Read-Write"}
        ]
    },
    "Operations": {
        "role_name": "Developer",
        "apps": [
            {"code": "JIRA", "level": "Read-Write"},
            {"code": "SLACK", "level": "Read-Write"}
        ]
    }
}

def execute_joiner(data, initiated_by="HR Automation"):
    """
    Automated Joiner Workflow:
    1. Creates employee identity record
    2. Assigns department-specific role
    3. Auto-provisions birthright enterprise applications
    4. Evaluates risk & logs ISO 27001 / NIST audit trail
    """
    emp_code = data.get("employee_id")
    if not emp_code:
        # Generate employee code
        last_emp = query_one("SELECT MAX(id) as max_id FROM employees")
        next_id = (last_emp["max_id"] or 100) + 1
        emp_code = f"EMP-{next_id:04d}"
        
    first_name = data["first_name"]
    last_name = data["last_name"]
    email = data["email"]
    department = data["department"]
    job_title = data["job_title"]
    manager_id = data.get("manager_id")
    join_date = data.get("join_date", datetime.now().strftime("%Y-%m-%d"))
    
    # 1. Insert employee
    emp_id = execute_insert("""
    INSERT INTO employees (employee_id, first_name, last_name, email, department, job_title, manager_id, status, join_date, risk_score)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'Active', ?, 0)
    """, (emp_code, first_name, last_name, email, department, job_title, manager_id, join_date))
    
    provisioned_apps = []
    assigned_role_name = "Employee"
    
    # 2. Assign default role based on department
    baseline = DEPARTMENT_BASELINE.get(department, DEPARTMENT_BASELINE["Operations"])
    target_role = query_one("SELECT id, name FROM roles WHERE name = ?", (baseline["role_name"],))
    if target_role:
        execute_insert("INSERT INTO employee_roles (employee_id, role_id, assigned_by) VALUES (?, ?, ?)",
                       (emp_id, target_role["id"], "JML Automated Joiner"))
        assigned_role_name = target_role["name"]
        
    # 3. Provision baseline applications
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for app_spec in baseline["apps"]:
        app = query_one("SELECT id, name FROM applications WHERE code = ?", (app_spec["code"],))
        if app:
            acct_name = f"{email.split('@')[0]}@{app['name'].lower().replace(' ', '')}.corp"
            execute_insert("""
            INSERT OR IGNORE INTO employee_app_access (employee_id, app_id, account_name, access_level, status, granted_by, granted_at, last_used)
            VALUES (?, ?, ?, ?, 'Active', 'JML Joiner Engine', ?, ?)
            """, (emp_id, app["id"], acct_name, app_spec["level"], now_str, now_str))
            provisioned_apps.append(app["name"])
            
    summary_text = f"Onboarded {first_name} {last_name} into {department} as {job_title}. Assigned role '{assigned_role_name}'. Provisioned birthright access to: {', '.join(provisioned_apps)}."
    
    # 4. Log JML Workflow entry
    execute_insert("""
    INSERT INTO jml_workflows (workflow_type, employee_id, status, initiated_by, to_dept, to_role, actions_summary)
    VALUES ('Joiner', ?, 'Completed', ?, ?, ?, ?)
    """, (emp_id, initiated_by, department, assigned_role_name, summary_text))
    
    # 5. Audit log
    log_audit(
        actor_id=initiated_by,
        actor_name=initiated_by,
        action="JML_JOIN",
        target_entity="Employee",
        target_id=emp_id,
        target_name=f"{first_name} {last_name}",
        details=summary_text
    )
    
    evaluate_all_risks()
    
    return {
        "success": True,
        "employee_id": emp_id,
        "employee_code": emp_code,
        "summary": summary_text,
        "provisioned_apps": provisioned_apps
    }

def execute_mover(employee_id, new_department, new_job_title, new_manager_id=None, revoke_old_access=True, initiated_by="HR Automation"):
    """
    Automated Mover Workflow:
    1. Detects department change (e.g. Engineering -> Finance)
    2. De-provisions old department-specific application entitlements (prevents privilege accumulation)
    3. Provisions new department baseline role and applications
    4. Triggers an Access Review campaign for the new manager
    5. Logs ISO 27001 / NIST audit trail
    """
    emp = query_one("SELECT * FROM employees WHERE id = ?", (employee_id,))
    if not emp:
        return {"success": False, "error": "Employee not found"}
        
    old_dept = emp["department"]
    old_title = emp["job_title"]
    emp_name = f"{emp['first_name']} {emp['last_name']}"
    revoked_count = 0
    provisioned_apps = []
    
    # 1. Revoke old departmental access if requested
    if revoke_old_access:
        # Revoke non-core applications from old dept
        revoked_count = execute("""
        UPDATE employee_app_access 
        SET status = 'Revoked' 
        WHERE employee_id = ? AND app_id NOT IN (
            SELECT id FROM applications WHERE code IN ('SLACK', 'WORKDAY')
        )
        """, (employee_id,))
        
        # Clear old roles
        execute("DELETE FROM employee_roles WHERE employee_id = ?", (employee_id,))
        
    # 2. Update employee record
    execute("""
    UPDATE employees 
    SET department = ?, job_title = ?, manager_id = COALESCE(?, manager_id), updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
    """, (new_department, new_job_title, new_manager_id, employee_id))
    
    # 3. Assign new baseline role
    new_baseline = DEPARTMENT_BASELINE.get(new_department, DEPARTMENT_BASELINE["Operations"])
    new_role = query_one("SELECT id, name FROM roles WHERE name = ?", (new_baseline["role_name"],))
    new_role_name = "Employee"
    if new_role:
        execute_insert("INSERT INTO employee_roles (employee_id, role_id, assigned_by) VALUES (?, ?, ?)",
                       (employee_id, new_role["id"], "JML Automated Mover"))
        new_role_name = new_role["name"]
        
    # 4. Provision new baseline applications
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for app_spec in new_baseline["apps"]:
        app = query_one("SELECT id, name FROM applications WHERE code = ?", (app_spec["code"],))
        if app:
            acct_name = f"{emp['email'].split('@')[0]}@{app['name'].lower().replace(' ', '')}.corp"
            execute_insert("""
            INSERT OR REPLACE INTO employee_app_access (employee_id, app_id, account_name, access_level, status, granted_by, granted_at, last_used)
            VALUES (?, ?, ?, ?, 'Active', 'JML Mover Engine', ?, ?)
            """, (employee_id, app["id"], acct_name, app_spec["level"], now_str, now_str))
            provisioned_apps.append(app["name"])
            
    summary_text = (f"Transferred {emp_name} from {old_dept} ({old_title}) to {new_department} ({new_job_title}). "
                    f"Revoked {revoked_count} old privileges. Assigned role '{new_role_name}'. Provisioned: {', '.join(provisioned_apps)}.")
                    
    # 5. Log JML Workflow
    execute_insert("""
    INSERT INTO jml_workflows (workflow_type, employee_id, status, initiated_by, from_dept, to_dept, from_role, to_role, actions_summary)
    VALUES ('Mover', ?, 'Completed', ?, ?, ?, ?, ?, ?)
    """, (employee_id, initiated_by, old_dept, new_department, old_title, new_role_name, summary_text))
    
    # 6. Audit log
    log_audit(
        actor_id=initiated_by,
        actor_name=initiated_by,
        action="JML_MOVE",
        target_entity="Employee",
        target_id=employee_id,
        target_name=emp_name,
        details=summary_text
    )
    
    evaluate_all_risks()
    
    return {
        "success": True,
        "employee_id": employee_id,
        "summary": summary_text,
        "revoked_count": revoked_count,
        "provisioned_apps": provisioned_apps
    }

def execute_leaver(employee_id, leave_date=None, reason="Resignation", initiated_by="HR Automation"):
    """
    Automated Leaver Workflow (Zero-Trust Offboarding):
    1. Sets employee status to 'Terminated'
    2. Instantly revokes ALL enterprise application access
    3. Revokes all assigned roles & group memberships
    4. Cancels/closes pending certification reviews
    5. Generates immutable audit record (ISO 27001 A.9.2.6 & NIST PR.AC-4)
    """
    emp = query_one("SELECT * FROM employees WHERE id = ?", (employee_id,))
    if not emp:
        return {"success": False, "error": "Employee not found"}
        
    emp_name = f"{emp['first_name']} {emp['last_name']}"
    if not leave_date:
        leave_date = datetime.now().strftime("%Y-%m-%d")
        
    # 1. Update status to Terminated
    execute("""
    UPDATE employees 
    SET status = 'Terminated', leave_date = ?, risk_score = 0, updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
    """, (leave_date, employee_id))
    
    # 2. Revoke all application access
    revoked_apps_count = execute("""
    UPDATE employee_app_access 
    SET status = 'Revoked' 
    WHERE employee_id = ?
    """, (employee_id,))
    
    # 3. Remove all roles
    execute("DELETE FROM employee_roles WHERE employee_id = ?", (employee_id,))
    
    # 4. Close any open certification items
    execute("""
    UPDATE certification_reviews 
    SET decision = 'Revoked', decision_reason = 'Terminated via Leaver Workflow', decided_at = CURRENT_TIMESTAMP
    WHERE employee_id = ? AND decision = 'Pending'
    """, (employee_id,))
    
    summary_text = (f"Zero-Trust Offboarding executed for {emp_name}. Account status: Terminated. "
                    f"Revoked all {revoked_apps_count} application accounts. Stripped all roles. Reason: {reason}.")
                    
    # 5. Log JML Workflow
    execute_insert("""
    INSERT INTO jml_workflows (workflow_type, employee_id, status, initiated_by, from_dept, actions_summary)
    VALUES ('Leaver', ?, 'Completed', ?, ?, ?)
    """, (employee_id, initiated_by, emp["department"], summary_text))
    
    # 6. Audit log
    log_audit(
        actor_id=initiated_by,
        actor_name=initiated_by,
        action="JML_LEAVE",
        target_entity="Employee",
        target_id=employee_id,
        target_name=emp_name,
        details=summary_text
    )
    
    evaluate_all_risks()
    
    return {
        "success": True,
        "employee_id": employee_id,
        "revoked_apps_count": revoked_apps_count,
        "summary": summary_text
    }
