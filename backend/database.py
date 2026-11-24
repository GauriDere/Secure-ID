import sqlite3
import os
import threading
from config import Config

_local = threading.local()

SCHEMA_SQL = """
-- 1. Employees Table: Employee Information
CREATE TABLE IF NOT EXISTS employees (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id VARCHAR(50) UNIQUE NOT NULL,
    first_name VARCHAR(100) NOT NULL,
    last_name VARCHAR(100) NOT NULL,
    email VARCHAR(150) UNIQUE NOT NULL,
    department VARCHAR(100) NOT NULL,
    job_title VARCHAR(100) NOT NULL,
    manager_id INTEGER,
    status VARCHAR(50) NOT NULL DEFAULT 'Active', -- Active, Inactive, Suspended, Terminated
    join_date VARCHAR(20) NOT NULL,
    leave_date VARCHAR(20),
    last_login VARCHAR(30),
    risk_score INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (manager_id) REFERENCES employees(id) ON DELETE SET NULL
);

-- System Users Table (Admin, Manager, Auditor login)
CREATE TABLE IF NOT EXISTS system_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username VARCHAR(100) UNIQUE NOT NULL,
    email VARCHAR(150) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(50) NOT NULL DEFAULT 'Admin', -- Admin, Security_Auditor, Manager, HR_Admin
    employee_id INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (employee_id) REFERENCES employees(id) ON DELETE SET NULL
);

-- 2. Roles Table: Available Organizational Roles
CREATE TABLE IF NOT EXISTS roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name VARCHAR(100) UNIQUE NOT NULL,
    description TEXT,
    department VARCHAR(100),
    is_system_role INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 3. Permissions Table: System Permissions
CREATE TABLE IF NOT EXISTS permissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name VARCHAR(100) NOT NULL,
    code VARCHAR(100) UNIQUE NOT NULL,
    description TEXT,
    risk_level VARCHAR(20) NOT NULL DEFAULT 'Low', -- Low, Medium, High, Critical
    category VARCHAR(50) NOT NULL DEFAULT 'General',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 4. Employee-Role Mapping
CREATE TABLE IF NOT EXISTS employee_roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id INTEGER NOT NULL,
    role_id INTEGER NOT NULL,
    assigned_by VARCHAR(100) NOT NULL DEFAULT 'System',
    assigned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(employee_id, role_id),
    FOREIGN KEY (employee_id) REFERENCES employees(id) ON DELETE CASCADE,
    FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
);

-- 5. Role-Permission Mapping
CREATE TABLE IF NOT EXISTS role_permissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    role_id INTEGER NOT NULL,
    permission_id INTEGER NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(role_id, permission_id),
    FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE,
    FOREIGN KEY (permission_id) REFERENCES permissions(id) ON DELETE CASCADE
);

-- 6. Applications Table: Connected Application Records
CREATE TABLE IF NOT EXISTS applications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name VARCHAR(100) UNIQUE NOT NULL,
    code VARCHAR(50) UNIQUE NOT NULL,
    category VARCHAR(50) NOT NULL, -- Cloud, ERP, Code, HRIS, CRM, Financial
    description TEXT,
    criticality VARCHAR(20) NOT NULL DEFAULT 'Medium', -- Low, Medium, High, Critical
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Connected Application Accounts / Entitlements
CREATE TABLE IF NOT EXISTS employee_app_access (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id INTEGER NOT NULL,
    app_id INTEGER NOT NULL,
    account_name VARCHAR(150) NOT NULL,
    access_level VARCHAR(50) NOT NULL DEFAULT 'Read-Only', -- Read-Only, Read-Write, Admin, Superuser
    status VARCHAR(50) NOT NULL DEFAULT 'Active', -- Active, Revoked, Suspended
    granted_by VARCHAR(100) NOT NULL DEFAULT 'System',
    granted_at VARCHAR(30) NOT NULL,
    last_used VARCHAR(30),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(employee_id, app_id, account_name),
    FOREIGN KEY (employee_id) REFERENCES employees(id) ON DELETE CASCADE,
    FOREIGN KEY (app_id) REFERENCES applications(id) ON DELETE CASCADE
);

-- 7. Access Requests Table: Access Request and Approval Status
CREATE TABLE IF NOT EXISTS access_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id INTEGER NOT NULL,
    request_type VARCHAR(50) NOT NULL, -- Role, Application
    target_id INTEGER NOT NULL,
    target_name VARCHAR(100) NOT NULL,
    access_level VARCHAR(50) DEFAULT 'Read-Write',
    justification TEXT NOT NULL,
    status VARCHAR(50) NOT NULL DEFAULT 'Pending', -- Pending, Approved, Rejected
    requested_by VARCHAR(100) NOT NULL,
    reviewed_by VARCHAR(100),
    reviewed_at VARCHAR(30),
    review_comments TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (employee_id) REFERENCES employees(id) ON DELETE CASCADE
);

-- 8. Access Reviews Table: Manager Certification Records
CREATE TABLE IF NOT EXISTS access_reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_name VARCHAR(150) NOT NULL,
    employee_id INTEGER NOT NULL,
    app_access_id INTEGER,
    role_id INTEGER,
    item_type VARCHAR(50) NOT NULL, -- Application, Role
    item_name VARCHAR(150) NOT NULL,
    reviewer_id INTEGER,
    reviewer_name VARCHAR(100) NOT NULL DEFAULT 'Manager',
    decision VARCHAR(50) NOT NULL DEFAULT 'Pending', -- Pending, Approved, Revoked
    decision_reason TEXT,
    decided_at VARCHAR(30),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (employee_id) REFERENCES employees(id) ON DELETE CASCADE,
    FOREIGN KEY (app_access_id) REFERENCES employee_app_access(id) ON DELETE SET NULL,
    FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE SET NULL,
    FOREIGN KEY (reviewer_id) REFERENCES employees(id) ON DELETE SET NULL
);

-- SoD & Risk Rules Reference Table
CREATE TABLE IF NOT EXISTS risk_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_code VARCHAR(50) UNIQUE NOT NULL,
    name VARCHAR(150) NOT NULL,
    description TEXT NOT NULL,
    category VARCHAR(50) NOT NULL, -- SoD, Inactive, Excessive, Privileged, Former_Employee
    severity VARCHAR(20) NOT NULL, -- Low, Medium, High, Critical
    risk_score_impact INTEGER NOT NULL DEFAULT 25,
    conflicting_permission_a VARCHAR(100),
    conflicting_permission_b VARCHAR(100),
    is_active INTEGER DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 9. Risk Assessments Table: Employee Risk Scores and Findings
CREATE TABLE IF NOT EXISTS risk_assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id INTEGER NOT NULL,
    risk_score INTEGER NOT NULL,
    risk_tier VARCHAR(20) NOT NULL, -- Low, Medium, High, Critical
    condition_name VARCHAR(150) NOT NULL, -- e.g. "Former employee account still active"
    condition_code VARCHAR(50) NOT NULL,
    points INTEGER NOT NULL,
    severity VARCHAR(20) NOT NULL,
    details TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    status VARCHAR(50) NOT NULL DEFAULT 'Open', -- Open, Remediated, Accepted
    remediated_at VARCHAR(30),
    remediated_by VARCHAR(100),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (employee_id) REFERENCES employees(id) ON DELETE CASCADE
);

-- 10. Audit Logs Table: Record of Security-Related Activities
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    actor_id VARCHAR(100) NOT NULL DEFAULT 'System',
    actor_name VARCHAR(100) NOT NULL DEFAULT 'System',
    action VARCHAR(50) NOT NULL, -- CREATE, UPDATE, DELETE, GRANT, REVOKE, JML_JOIN, JML_MOVE, JML_LEAVE, CERTIFY_APPROVE, CERTIFY_REVOKE, SOD_DETECT
    target_entity VARCHAR(100) NOT NULL, -- Employee, Role, Permission, AppAccess, Certification
    target_id VARCHAR(50),
    target_name VARCHAR(150),
    details TEXT,
    ip_address VARCHAR(50) DEFAULT '127.0.0.1',
    iso27001_control VARCHAR(100),
    nist_control VARCHAR(100)
);

-- Joiner-Mover-Leaver Automation History
CREATE TABLE IF NOT EXISTS jml_workflows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workflow_type VARCHAR(50) NOT NULL, -- Joiner, Mover, Leaver
    employee_id INTEGER NOT NULL,
    status VARCHAR(50) NOT NULL DEFAULT 'Completed',
    initiated_by VARCHAR(100) NOT NULL DEFAULT 'HR Automation',
    from_dept VARCHAR(100),
    to_dept VARCHAR(100),
    from_role VARCHAR(100),
    to_role VARCHAR(100),
    actions_summary TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (employee_id) REFERENCES employees(id) ON DELETE CASCADE
);
"""

def get_db():
    if Config.DB_TYPE == "mysql":
        import pymysql
        conn = pymysql.connect(
            host=Config.MYSQL_HOST,
            port=Config.MYSQL_PORT,
            user=Config.MYSQL_USER,
            password=Config.MYSQL_PASSWORD,
            database=Config.MYSQL_DATABASE,
            cursorclass=pymysql.cursors.DictCursor,
            autocommit=True
        )
        return conn
    else:
        conn = sqlite3.connect(Config.SQLITE_PATH)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

def adapt_sql(sql):
    if Config.DB_TYPE == "mysql":
        return sql.replace("?", "%s")
    return sql

def query_all(sql, params=None):
    if params is None:
        params = ()
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(adapt_sql(sql), params)
        rows = cur.fetchall()
        if Config.DB_TYPE == "sqlite":
            return [dict(row) for row in rows]
        return rows
    finally:
        conn.close()

def query_one(sql, params=None):
    if params is None:
        params = ()
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(adapt_sql(sql), params)
        row = cur.fetchone()
        if row is None:
            return None
        if Config.DB_TYPE == "sqlite":
            return dict(row)
        return row
    finally:
        conn.close()

def execute(sql, params=None):
    if params is None:
        params = ()
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(adapt_sql(sql), params)
        if Config.DB_TYPE == "sqlite":
            conn.commit()
        return cur.rowcount
    finally:
        conn.close()

def execute_insert(sql, params=None):
    if params is None:
        params = ()
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(adapt_sql(sql), params)
        if Config.DB_TYPE == "sqlite":
            conn.commit()
        return cur.lastrowid
    finally:
        conn.close()

def init_db():
    if Config.DB_TYPE == "sqlite":
        conn = get_db()
        try:
            conn.executescript(SCHEMA_SQL)
            conn.commit()
        finally:
            conn.close()
    else:
        conn = get_db()
        try:
            cur = conn.cursor()
            for statement in SCHEMA_SQL.split(";"):
                stmt = statement.strip()
                if stmt:
                    mysql_stmt = stmt.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "INT PRIMARY KEY AUTO_INCREMENT")
                    cur.execute(mysql_stmt)
        finally:
            conn.close()
