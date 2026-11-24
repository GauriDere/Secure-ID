import datetime
from database import get_db, execute, execute_insert, query_one
from routes.auth import hash_password
from services.risk_engine import evaluate_all_risks

def seed_database():
    """
    Populates the database with realistic enterprise identity governance data,
    including the exact EMP102 high-risk employee specified in the user prompt.
    """
    # Check if already seeded
    emp_count = query_one("SELECT COUNT(*) as c FROM employees")["c"]
    if emp_count > 0:
        print("Database already contains data, re-evaluating risk engine...")
        evaluate_all_risks()
        return

    print("Seeding SecureID database with enterprise IGA data...")

    # 1. System Users (Console access)
    users = [
        ("admin", "admin@secureid.local", hash_password("Admin@1234"), "Admin"),
        ("manager", "manager@secureid.local", hash_password("Manager@1234"), "Manager"),
        ("auditor", "auditor@secureid.local", hash_password("Auditor@1234"), "Security_Auditor")
    ]
    for u in users:
        execute_insert("INSERT INTO system_users (username, email, password_hash, role) VALUES (?, ?, ?, ?)", u)

    # 2. Enterprise Applications
    apps = [
        ("AWS Production Cloud", "AWS_PROD", "Cloud", "Production cloud infrastructure and Kubernetes clusters", "Critical"),
        ("SAP ERP Financials", "SAP_ERP", "Financial", "Core enterprise financial accounting, general ledger, and invoices", "Critical"),
        ("GitHub Enterprise", "GITHUB", "Code", "Source code repositories, pull requests, and CI/CD pipelines", "High"),
        ("Workday HRIS", "WORKDAY", "HRIS", "Human capital management, employee profiles, and payroll records", "High"),
        ("Salesforce CRM", "SALESFORCE", "CRM", "Customer relationship management, sales pipelines, and contracts", "Medium"),
        ("Jira Enterprise", "JIRA", "Operations", "Agile sprint tracking, issue management, and service desk", "Medium"),
        ("Slack Corporate", "SLACK", "Communication", "Real-time enterprise workspace and collaboration channels", "Low")
    ]
    app_ids = {}
    for a in apps:
        app_id = execute_insert("INSERT INTO applications (name, code, category, description, criticality) VALUES (?, ?, ?, ?, ?)", a)
        app_ids[a[1]] = app_id

    # 3. Permissions Catalog
    perms = [
        # Finance
        ("Create Vendor", "vendor:create", "Ability to onboard new vendors into SAP", "Medium", "Finance"),
        ("Approve Payment", "payment:approve", "Authorization to release vendor payments over $10,000", "Critical", "Finance"),
        ("Process Invoice", "invoice:process", "Enter and reconcile accounts payable invoices", "Medium", "Finance"),
        ("View Financial Ledger", "ledger:view", "Read-only access to corporate balance sheets", "Low", "Finance"),
        # Engineering / IT
        ("Commit Source Code", "code:commit", "Push commits to production repositories", "Medium", "Engineering"),
        ("Deploy Production", "prod:deploy", "Direct release trigger for production clusters", "Critical", "Engineering"),
        ("AWS Root Admin", "aws:root_admin", "Full IAM administrative privileges on AWS cloud", "Critical", "Engineering"),
        ("Database Read-Write", "db:write", "Modify production application database tables", "High", "Engineering"),
        ("Jira Ticket Admin", "jira:admin", "Configure workflows and projects in Jira", "Low", "Engineering"),
        # HR
        ("Edit Employee Profile", "hr:employee_edit", "Update employee records, department, and salary", "High", "HR"),
        ("Disburse Payroll", "payroll:disburse", "Execute monthly automated payroll transactions", "Critical", "HR"),
        ("View HR Documents", "hr:docs_view", "Access personnel performance reviews and contracts", "Low", "HR"),
        # Security & Audit
        ("IAM Administration", "iam:admin", "Create, edit, and revoke system access permissions", "Critical", "Security"),
        ("Delete Audit Logs", "audit:delete_logs", "Ability to truncate or remove system audit logs", "Critical", "Security"),
        ("View Audit Logs", "audit:view", "Read-only access to compliance logs and reports", "Low", "Security"),
        # Sales
        ("Create Sales Quote", "sales:quote_create", "Draft customer contracts and pricing proposals", "Low", "Sales"),
        ("Approve Discount", "sales:discount_approve", "Approve customer discounts exceeding 20%", "High", "Sales")
    ]
    perm_ids = {}
    for p in perms:
        pid = execute_insert("INSERT INTO permissions (name, code, description, risk_level, category) VALUES (?, ?, ?, ?, ?)", p)
        perm_ids[p[1]] = pid

    # 4. Roles (RBAC)
    roles = [
        ("Admin", "Full administrative control over identity platform and security policies", "Security", 1),
        ("Developer", "Software development, code repository access, and local testing", "Engineering", 0),
        ("DevOps Engineer", "Cloud infrastructure management, CI/CD pipelines, and cluster ops", "Engineering", 0),
        ("Finance", "Accounts payable, general ledger accounting, and financial reconciliations", "Finance", 0),
        ("HR", "Employee onboarding, lifecycle transitions, and personnel management", "Human Resources", 0),
        ("Sales", "Client relationship management, quotes, and customer pipeline", "Sales", 0),
        ("Security Auditor", "Independent access review, audit verification, and compliance oversight", "Audit", 0)
    ]
    role_ids = {}
    for r in roles:
        rid = execute_insert("INSERT INTO roles (name, description, department, is_system_role) VALUES (?, ?, ?, ?)", r)
        role_ids[r[0]] = rid

    # Map Permissions to Roles
    role_perm_mappings = {
        "Admin": ["iam:admin", "audit:view", "audit:delete_logs"],
        "Developer": ["code:commit", "jira:admin"],
        "DevOps Engineer": ["code:commit", "prod:deploy", "aws:root_admin", "db:write", "jira:admin"],
        "Finance": ["invoice:process", "ledger:view"],
        "HR": ["hr:employee_edit", "hr:docs_view"],
        "Sales": ["sales:quote_create"],
        "Security Auditor": ["audit:view", "ledger:view", "hr:docs_view"]
    }
    for rname, plist in role_perm_mappings.items():
        rid = role_ids[rname]
        for pcode in plist:
            pid = perm_ids[pcode]
            execute_insert("INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?)", (rid, pid))

    # 5. Risk Rules (SoD & Security Policies)
    rules = [
        ("SOD-01", "Finance Maker-Checker Conflict", "Segregation of duties: Employee cannot both create vendors and approve payments.", "SoD", "Critical", 40, "vendor:create", "payment:approve"),
        ("SOD-02", "Developer Production Deployment Conflict", "Segregation of duties: Software developers cannot possess direct production deploy rights.", "SoD", "Critical", 40, "code:commit", "prod:deploy"),
        ("SOD-03", "HR & Payroll Dual Control Conflict", "Segregation of duties: Employee cannot modify employee records and disburse payroll.", "SoD", "Critical", 40, "hr:employee_edit", "payroll:disburse"),
        ("SOD-04", "Privileged IAM & Audit Bypass Conflict", "Segregation of duties: IAM administrators must not have privileges to delete audit logs.", "SoD", "Critical", 40, "iam:admin", "audit:delete_logs"),
        ("SOD-05", "Sales Quote & Discount Dual Approval", "Segregation of duties: Sales reps cannot generate quotes and self-approve discounts.", "SoD", "High", 40, "sales:quote_create", "sales:discount_approve"),
        ("RSK-INACTIVE", "Inactive Account Retaining Access", "Accounts with no activity for > 60 days must be reviewed or suspended.", "Inactive", "Medium", 20, None, None),
        ("RSK-EXCESSIVE", "Excessive Permissions Accumulation", "Employees with > 8 entitlements exceed standard departmental baseline.", "Excessive", "High", 25, None, None),
        ("RSK-PRIVILEGED", "Privileged Administrative Entitlements", "Privileged administrative access requires heightened governance and monitoring.", "Privileged", "High", 30, None, None),
        ("RSK-ORPHAN", "Former Employee Account Still Active", "Terminated or departed employees retaining active system accounts.", "Former_Employee", "Critical", 50, None, None)
    ]
    for rule in rules:
        execute_insert("INSERT INTO risk_rules (rule_code, name, description, category, severity, risk_score_impact, conflicting_permission_a, conflicting_permission_b) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rule)

    # 6. Employees (Identities)
    # NOTE: EMP102 is specifically crafted to match the exact user specification:
    # Detected issues:
    # - Excessive permissions: +25
    # - Privileged access: +30
    # - Inactive account: +20
    # Score: 70/100 (High Risk)
    employees = [
        ("EMP101", "Gauri", "Kulkarni", "gauri.kulkarni@secureid.local", "Engineering", "Senior Software Engineer", None, "Active", "2024-03-15", None, "2026-11-23 09:30:00"),
        ("EMP102", "Alex", "Rivera", "alex.rivera@secureid.local", "Engineering", "Lead Infrastructure Engineer", 1, "Active", "2023-01-10", None, "2026-08-10 14:20:00"), # Inactive > 90 days!
        ("EMP103", "David", "Miller", "david.miller@secureid.local", "Sales", "Former Account Executive", 1, "Terminated", "2023-06-01", "2026-10-15", "2026-10-14 17:00:00"), # Terminated but has active accounts!
        ("EMP104", "Elena", "Rostova", "elena.rostova@secureid.local", "Finance", "Senior Financial Controller", 1, "Active", "2023-09-01", None, "2026-11-24 08:45:00"), # SoD conflict!
        ("EMP105", "Marcus", "Chen", "marcus.chen@secureid.local", "Human Resources", "HR Operations Lead", 1, "Active", "2024-01-20", None, "2026-11-22 11:15:00"),
        ("EMP106", "Sarah", "Connor", "sarah.connor@secureid.local", "Engineering", "Frontend Developer", 1, "Active", "2025-02-01", None, "2026-11-24 10:00:00"),
        ("EMP107", "James", "Wilson", "james.wilson@secureid.local", "Finance", "Staff Accountant", 4, "Active", "2025-05-15", None, "2026-11-23 15:40:00"),
        ("EMP108", "Priya", "Patel", "priya.patel@secureid.local", "Engineering", "DevOps Specialist", 1, "Active", "2024-11-01", None, "2026-11-24 12:20:00"),
        ("EMP109", "Robert", "Langdon", "robert.langdon@secureid.local", "Sales", "VP of Enterprise Sales", None, "Active", "2022-04-10", None, "2026-11-24 13:10:00"),
        ("EMP110", "Aisha", "Khan", "aisha.khan@secureid.local", "Security", "Lead Security Auditor", None, "Active", "2023-08-01", None, "2026-11-24 14:00:00")
    ]
    emp_ids = {}
    for e in employees:
        eid = execute_insert("""
            INSERT INTO employees (employee_id, first_name, last_name, email, department, job_title, manager_id, status, join_date, leave_date, last_login, risk_score)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
        """, e)
        emp_ids[e[0]] = eid

    # 7. Assign Roles to Employees
    # EMP101: Developer (Normal compliant)
    execute_insert("INSERT INTO employee_roles (employee_id, role_id, assigned_by) VALUES (?, ?, 'HR Onboarding')", (emp_ids["EMP101"], role_ids["Developer"]))
    
    # EMP102: Lead Cloud Architect (8 permissions = EXCESSIVE (+25) + PRIVILEGED AWS (+30) + INACTIVE (+20) = 75 pts High Risk!)
    emp102_role_id = execute_insert("INSERT INTO roles (name, description, department, is_system_role) VALUES ('Cloud Infrastructure Lead', 'Enterprise cloud engineering & platform operations', 'Engineering', 0)")
    emp102_perms = ["aws:root_admin", "db:write", "jira:admin", "ledger:view", "hr:docs_view", "sales:quote_create", "audit:view", "invoice:process"]
    for pcode in emp102_perms:
        execute_insert("INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?)", (emp102_role_id, perm_ids[pcode]))
    execute_insert("INSERT INTO employee_roles (employee_id, role_id, assigned_by) VALUES (?, ?, 'IT Director')", (emp_ids["EMP102"], emp102_role_id))
    
    # EMP103: Sales (Former employee)
    execute_insert("INSERT INTO employee_roles (employee_id, role_id, assigned_by) VALUES (?, ?, 'HR')", (emp_ids["EMP103"], role_ids["Sales"]))
    
    # EMP104: Finance (Has SoD Conflict)
    execute_insert("INSERT INTO employee_roles (employee_id, role_id, assigned_by) VALUES (?, ?, 'CFO')", (emp_ids["EMP104"], role_ids["Finance"]))
    # Give EMP104 explicit SoD permissions via custom assignment
    # Create custom SoD role for Elena
    sod_role_id = execute_insert("INSERT INTO roles (name, description, department, is_system_role) VALUES ('Treasury Approver', 'Disbursement authority', 'Finance', 0)")
    execute_insert("INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?)", (sod_role_id, perm_ids["vendor:create"]))
    execute_insert("INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?)", (sod_role_id, perm_ids["payment:approve"]))
    execute_insert("INSERT INTO employee_roles (employee_id, role_id, assigned_by) VALUES (?, ?, 'Finance Director')", (emp_ids["EMP104"], sod_role_id))

    # EMP105: HR
    execute_insert("INSERT INTO employee_roles (employee_id, role_id, assigned_by) VALUES (?, ?, 'HR Admin')", (emp_ids["EMP105"], role_ids["HR"]))
    # EMP106: Developer
    execute_insert("INSERT INTO employee_roles (employee_id, role_id, assigned_by) VALUES (?, ?, 'HR')", (emp_ids["EMP106"], role_ids["Developer"]))
    # EMP107: Finance
    execute_insert("INSERT INTO employee_roles (employee_id, role_id, assigned_by) VALUES (?, ?, 'HR')", (emp_ids["EMP107"], role_ids["Finance"]))
    # EMP108: DevOps
    execute_insert("INSERT INTO employee_roles (employee_id, role_id, assigned_by) VALUES (?, ?, 'HR')", (emp_ids["EMP108"], role_ids["DevOps Engineer"]))
    # EMP109: Sales
    execute_insert("INSERT INTO employee_roles (employee_id, role_id, assigned_by) VALUES (?, ?, 'HR')", (emp_ids["EMP109"], role_ids["Sales"]))
    # EMP110: Security Auditor
    execute_insert("INSERT INTO employee_roles (employee_id, role_id, assigned_by) VALUES (?, ?, 'CISO')", (emp_ids["EMP110"], role_ids["Security Auditor"]))

    # 8. Connected Application Accounts
    # EMP101
    execute_insert("INSERT INTO employee_app_access (employee_id, app_id, account_name, access_level, status, granted_by, granted_at, last_used) VALUES (?, ?, 'gauri@github.corp', 'Read-Write', 'Active', 'JML', '2024-03-15', '2026-11-23')", (emp_ids["EMP101"], app_ids["GITHUB"]))
    execute_insert("INSERT INTO employee_app_access (employee_id, app_id, account_name, access_level, status, granted_by, granted_at, last_used) VALUES (?, ?, 'gauri@jira.corp', 'Read-Write', 'Active', 'JML', '2024-03-15', '2026-11-23')", (emp_ids["EMP101"], app_ids["JIRA"]))
    execute_insert("INSERT INTO employee_app_access (employee_id, app_id, account_name, access_level, status, granted_by, granted_at, last_used) VALUES (?, ?, 'gauri@slack.corp', 'Read-Write', 'Active', 'JML', '2024-03-15', '2026-11-23')", (emp_ids["EMP101"], app_ids["SLACK"]))

    # EMP102 (Alex Rivera) -> Active accounts + AWS Admin + Inactive last_used > 90 days!
    execute_insert("INSERT INTO employee_app_access (employee_id, app_id, account_name, access_level, status, granted_by, granted_at, last_used) VALUES (?, ?, 'alex.admin@aws.corp', 'Admin', 'Active', 'SecOps', '2023-01-10', '2026-08-10')", (emp_ids["EMP102"], app_ids["AWS_PROD"]))
    execute_insert("INSERT INTO employee_app_access (employee_id, app_id, account_name, access_level, status, granted_by, granted_at, last_used) VALUES (?, ?, 'alex@github.corp', 'Read-Write', 'Active', 'JML', '2023-01-10', '2026-08-10')", (emp_ids["EMP102"], app_ids["GITHUB"]))
    execute_insert("INSERT INTO employee_app_access (employee_id, app_id, account_name, access_level, status, granted_by, granted_at, last_used) VALUES (?, ?, 'alex@jira.corp', 'Read-Write', 'Active', 'JML', '2023-01-10', '2026-08-10')", (emp_ids["EMP102"], app_ids["JIRA"]))
    execute_insert("INSERT INTO employee_app_access (employee_id, app_id, account_name, access_level, status, granted_by, granted_at, last_used) VALUES (?, ?, 'alex@slack.corp', 'Read-Write', 'Active', 'JML', '2023-01-10', '2026-08-10')", (emp_ids["EMP102"], app_ids["SLACK"]))

    # EMP103 (David Miller - Former employee still retaining accounts! ORPHAN!)
    execute_insert("INSERT INTO employee_app_access (employee_id, app_id, account_name, access_level, status, granted_by, granted_at, last_used) VALUES (?, ?, 'david@salesforce.corp', 'Read-Write', 'Active', 'JML', '2023-06-01', '2026-10-14')", (emp_ids["EMP103"], app_ids["SALESFORCE"]))
    execute_insert("INSERT INTO employee_app_access (employee_id, app_id, account_name, access_level, status, granted_by, granted_at, last_used) VALUES (?, ?, 'david@slack.corp', 'Read-Write', 'Active', 'JML', '2023-06-01', '2026-10-14')", (emp_ids["EMP103"], app_ids["SLACK"]))

    # EMP104 (Elena Rostova - SAP ERP)
    execute_insert("INSERT INTO employee_app_access (employee_id, app_id, account_name, access_level, status, granted_by, granted_at, last_used) VALUES (?, ?, 'elena@sap.corp', 'Admin', 'Active', 'Finance Lead', '2023-09-01', '2026-11-24')", (emp_ids["EMP104"], app_ids["SAP_ERP"]))

    # 9. Access Requests (Table #7)
    requests_data = [
        (emp_ids["EMP101"], "Application", app_ids["AWS_PROD"], "AWS Production Cloud", "Read-Only", "Required to debug microservice production latency logs.", "Pending", "EMP101"),
        (emp_ids["EMP106"], "Role", role_ids["Developer"], "Developer", "Read-Write", "Standard engineering baseline after completed onboarding.", "Approved", "EMP106"),
        (emp_ids["EMP107"], "Application", app_ids["SAP_ERP"], "SAP ERP Financials", "Read-Write", "Need access to post quarterly depreciation journals.", "Approved", "EMP107"),
        (emp_ids["EMP109"], "Application", app_ids["AWS_PROD"], "AWS Production Cloud", "Admin", "Need access to view cloud billing dashboards.", "Rejected", "EMP109")
    ]
    for r in requests_data:
        execute_insert("""
            INSERT INTO access_requests (employee_id, request_type, target_id, target_name, access_level, justification, status, requested_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, r)

    # 10. Access Reviews (Table #8 - Manager Certification Records)
    reviews_data = [
        ("Q4 2026 Privileged Access Review", emp_ids["EMP102"], 4, None, "Application", "AWS Production Cloud (Admin)", 1, "Gauri Kulkarni", "Pending", None, None),
        ("Q4 2026 Privileged Access Review", emp_ids["EMP104"], 7, None, "Application", "SAP ERP Financials (Admin)", 1, "Gauri Kulkarni", "Pending", None, None),
        ("Q4 2026 Privileged Access Review", emp_ids["EMP103"], 5, None, "Application", "Salesforce CRM (Read-Write)", 1, "Gauri Kulkarni", "Pending", None, None),
        ("Q4 2026 Privileged Access Review", emp_ids["EMP101"], 1, None, "Application", "GitHub Enterprise (Read-Write)", 1, "Gauri Kulkarni", "Approved", "Legitimate developer access", "2026-11-20 14:00:00"),
        ("Q4 2026 Privileged Access Review", emp_ids["EMP108"], None, role_ids["DevOps Engineer"], "Role", "DevOps Engineer Role", 1, "Gauri Kulkarni", "Approved", "Active infrastructure duties", "2026-11-21 16:30:00")
    ]
    for rev in reviews_data:
        execute_insert("""
            INSERT INTO access_reviews (campaign_name, employee_id, app_access_id, role_id, item_type, item_name, reviewer_id, reviewer_name, decision, decision_reason, decided_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, rev)

    # 11. Initial Audit Logs (Table #10)
    audit_events = [
        ("System", "System Setup", "CREATE", "Database", "1", "SecureID Initialization", "Enterprise IGA governance catalog instantiated.", "A.12.4.1", "DE.CM-1"),
        ("HR Automation", "HR System", "JML_JOIN", "Employee", "1", "Gauri Kulkarni", "Onboarded Senior Software Engineer into Engineering.", "A.9.2.1", "PR.AC-1"),
        ("IT Lead", "Alex Rivera", "GRANT_APP_ACCESS", "EmployeeAppAccess", "4", "AWS Production Cloud", "Granted Admin access level on AWS Cloud.", "A.9.2.2", "PR.AC-6"),
        ("HR Automation", "HR System", "JML_LEAVE", "Employee", "3", "David Miller", "Initiated leaver event for former account executive.", "A.9.2.6", "PR.AC-4")
    ]
    for a in audit_events:
        execute_insert("""
            INSERT INTO audit_logs (actor_id, actor_name, action, target_entity, target_id, target_name, details, iso27001_control, nist_control)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, a)

    # Run initial risk detection scan to calculate risk scores and populate risk_assessments table
    evaluate_all_risks()
    print("Seed data completed successfully!")

if __name__ == "__main__":
    seed_database()
