-- =====================================================================
-- SecureID: Intelligent Identity & Access Governance Platform
-- Database Schema for MySQL 8.x / MariaDB
-- Contains the 10 core tables specified for SailPoint IGA Governance
-- =====================================================================

CREATE DATABASE IF NOT EXISTS secureid_governance;
USE secureid_governance;

-- 1. employees: Employee information (Identity Cube)
CREATE TABLE IF NOT EXISTS employees (
    id INT PRIMARY KEY AUTO_INCREMENT,
    employee_id VARCHAR(50) UNIQUE NOT NULL,
    first_name VARCHAR(100) NOT NULL,
    last_name VARCHAR(100) NOT NULL,
    email VARCHAR(150) UNIQUE NOT NULL,
    department VARCHAR(100) NOT NULL,
    job_title VARCHAR(100) NOT NULL,
    manager_id INT,
    status VARCHAR(50) NOT NULL DEFAULT 'Active', -- Active, Inactive, Suspended, Terminated
    join_date VARCHAR(20) NOT NULL,
    leave_date VARCHAR(20),
    last_login VARCHAR(30),
    risk_score INT NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (manager_id) REFERENCES employees(id) ON DELETE SET NULL,
    INDEX idx_emp_dept (department),
    INDEX idx_emp_status (status),
    INDEX idx_emp_risk (risk_score)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- system_users: Console authentication (Admin, Manager, Auditor)
CREATE TABLE IF NOT EXISTS system_users (
    id INT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(100) UNIQUE NOT NULL,
    email VARCHAR(150) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(50) NOT NULL DEFAULT 'Admin',
    employee_id INT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (employee_id) REFERENCES employees(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 2. roles: Available organizational roles (RBAC)
CREATE TABLE IF NOT EXISTS roles (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(100) UNIQUE NOT NULL,
    description TEXT,
    department VARCHAR(100),
    is_system_role TINYINT(1) DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 3. permissions: System permissions & entitlements
CREATE TABLE IF NOT EXISTS permissions (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(100) NOT NULL,
    code VARCHAR(100) UNIQUE NOT NULL,
    description TEXT,
    risk_level VARCHAR(20) NOT NULL DEFAULT 'Low', -- Low, Medium, High, Critical
    category VARCHAR(50) NOT NULL DEFAULT 'General',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_perm_risk (risk_level)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 4. employee_roles: Employee-role mapping
CREATE TABLE IF NOT EXISTS employee_roles (
    id INT PRIMARY KEY AUTO_INCREMENT,
    employee_id INT NOT NULL,
    role_id INT NOT NULL,
    assigned_by VARCHAR(100) NOT NULL DEFAULT 'System',
    assigned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_emp_role (employee_id, role_id),
    FOREIGN KEY (employee_id) REFERENCES employees(id) ON DELETE CASCADE,
    FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 5. role_permissions: Role-permission mapping
CREATE TABLE IF NOT EXISTS role_permissions (
    id INT PRIMARY KEY AUTO_INCREMENT,
    role_id INT NOT NULL,
    permission_id INT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_role_perm (role_id, permission_id),
    FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE,
    FOREIGN KEY (permission_id) REFERENCES permissions(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 6. applications: Connected application records
CREATE TABLE IF NOT EXISTS applications (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(100) UNIQUE NOT NULL,
    code VARCHAR(50) UNIQUE NOT NULL,
    category VARCHAR(50) NOT NULL,
    description TEXT,
    criticality VARCHAR(20) NOT NULL DEFAULT 'Medium',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- employee_app_access: Target application accounts and entitlements
CREATE TABLE IF NOT EXISTS employee_app_access (
    id INT PRIMARY KEY AUTO_INCREMENT,
    employee_id INT NOT NULL,
    app_id INT NOT NULL,
    account_name VARCHAR(150) NOT NULL,
    access_level VARCHAR(50) NOT NULL DEFAULT 'Read-Only',
    status VARCHAR(50) NOT NULL DEFAULT 'Active',
    granted_by VARCHAR(100) NOT NULL DEFAULT 'System',
    granted_at VARCHAR(30) NOT NULL,
    last_used VARCHAR(30),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_emp_app (employee_id, app_id, account_name),
    FOREIGN KEY (employee_id) REFERENCES employees(id) ON DELETE CASCADE,
    FOREIGN KEY (app_id) REFERENCES applications(id) ON DELETE CASCADE,
    INDEX idx_app_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 7. access_requests: Access request and approval status
CREATE TABLE IF NOT EXISTS access_requests (
    id INT PRIMARY KEY AUTO_INCREMENT,
    employee_id INT NOT NULL,
    request_type VARCHAR(50) NOT NULL,
    target_id INT NOT NULL,
    target_name VARCHAR(100) NOT NULL,
    access_level VARCHAR(50) DEFAULT 'Read-Write',
    justification TEXT NOT NULL,
    status VARCHAR(50) NOT NULL DEFAULT 'Pending',
    requested_by VARCHAR(100) NOT NULL,
    reviewed_by VARCHAR(100),
    reviewed_at VARCHAR(30),
    review_comments TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (employee_id) REFERENCES employees(id) ON DELETE CASCADE,
    INDEX idx_req_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 8. access_reviews: Manager certification records
CREATE TABLE IF NOT EXISTS access_reviews (
    id INT PRIMARY KEY AUTO_INCREMENT,
    campaign_name VARCHAR(150) NOT NULL,
    employee_id INT NOT NULL,
    app_access_id INT,
    role_id INT,
    item_type VARCHAR(50) NOT NULL,
    item_name VARCHAR(150) NOT NULL,
    reviewer_id INT,
    reviewer_name VARCHAR(100) NOT NULL DEFAULT 'Manager',
    decision VARCHAR(50) NOT NULL DEFAULT 'Pending',
    decision_reason TEXT,
    decided_at VARCHAR(30),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (employee_id) REFERENCES employees(id) ON DELETE CASCADE,
    FOREIGN KEY (app_access_id) REFERENCES employee_app_access(id) ON DELETE SET NULL,
    FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE SET NULL,
    FOREIGN KEY (reviewer_id) REFERENCES employees(id) ON DELETE SET NULL,
    INDEX idx_review_decision (decision)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- risk_rules: Configurable SoD and access policies
CREATE TABLE IF NOT EXISTS risk_rules (
    id INT PRIMARY KEY AUTO_INCREMENT,
    rule_code VARCHAR(50) UNIQUE NOT NULL,
    name VARCHAR(150) NOT NULL,
    description TEXT NOT NULL,
    category VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    risk_score_impact INT NOT NULL DEFAULT 25,
    conflicting_permission_a VARCHAR(100),
    conflicting_permission_b VARCHAR(100),
    is_active TINYINT(1) DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 9. risk_assessments: Employee risk scores and findings
CREATE TABLE IF NOT EXISTS risk_assessments (
    id INT PRIMARY KEY AUTO_INCREMENT,
    employee_id INT NOT NULL,
    risk_score INT NOT NULL,
    risk_tier VARCHAR(20) NOT NULL,
    condition_name VARCHAR(150) NOT NULL,
    condition_code VARCHAR(50) NOT NULL,
    points INT NOT NULL,
    severity VARCHAR(20) NOT NULL,
    details TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    status VARCHAR(50) NOT NULL DEFAULT 'Open',
    remediated_at VARCHAR(30),
    remediated_by VARCHAR(100),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (employee_id) REFERENCES employees(id) ON DELETE CASCADE,
    INDEX idx_risk_status (status),
    INDEX idx_risk_severity (severity)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 10. audit_logs: Record of security-related activities
CREATE TABLE IF NOT EXISTS audit_logs (
    id INT PRIMARY KEY AUTO_INCREMENT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    actor_id VARCHAR(100) NOT NULL DEFAULT 'System',
    actor_name VARCHAR(100) NOT NULL DEFAULT 'System',
    action VARCHAR(50) NOT NULL,
    target_entity VARCHAR(100) NOT NULL,
    target_id VARCHAR(50),
    target_name VARCHAR(150),
    details TEXT,
    ip_address VARCHAR(50) DEFAULT '127.0.0.1',
    iso27001_control VARCHAR(100),
    nist_control VARCHAR(100),
    INDEX idx_audit_action (action),
    INDEX idx_audit_time (timestamp)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- jml_workflows: Joiner-Mover-Leaver Automation History
CREATE TABLE IF NOT EXISTS jml_workflows (
    id INT PRIMARY KEY AUTO_INCREMENT,
    workflow_type VARCHAR(50) NOT NULL,
    employee_id INT NOT NULL,
    status VARCHAR(50) NOT NULL DEFAULT 'Completed',
    initiated_by VARCHAR(100) NOT NULL DEFAULT 'HR Automation',
    from_dept VARCHAR(100),
    to_dept VARCHAR(100),
    from_role VARCHAR(100),
    to_role VARCHAR(100),
    actions_summary TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (employee_id) REFERENCES employees(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
