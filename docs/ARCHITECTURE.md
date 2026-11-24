# SecureID Architecture & Application Flow

```
       ADMIN / MANAGER
              |
              v
       REACT DASHBOARD
              |
              v
        FLASK REST API
              |
       +------+------+
       |             |
       v             v
  MYSQL DATABASE   AUTHENTICATION
       |             |
       v             v
 IDENTITY DATA    ACCESS CONTROL
       |
       v
  RISK DETECTION ENGINE
       |
       +----------+
       |          |
       v          v
 RISK ALERTS   ACCESS REVIEW
       |          |
       +-----+----+
             |
             v
       AUDIT LOGS
             |
             v
      COMPLIANCE REPORT
```

## Relational Database Schema (10 Core MySQL Tables)

1. **`employees`**: Employee information & Identity Cube baseline (ID, Name, Email, Department, Job Title, Manager, Status, Join Date, Leave Date, Risk Score).
2. **`roles`**: Available organizational roles (Admin, Developer, Finance, HR, Sales, Security Auditor, DevOps).
3. **`permissions`**: System permissions & entitlements (Code, Risk Level, Category).
4. **`employee_roles`**: Employee-to-role mappings.
5. **`role_permissions`**: Role-to-permission mappings.
6. **`applications`**: Connected application records (AWS, SAP ERP, GitHub, Workday, Salesforce, Jira, Slack).
7. **`access_requests`**: Self-service access requests, justification, and approval status.
8. **`access_reviews`**: Manager certification records (Approve, Revoke, Decided By, Decided At).
9. **`risk_assessments`**: Employee risk scores, detected issues, points, and findings.
10. **`audit_logs`**: Immutable security-related activity log mapped to ISO 27001 & NIST CSF 2.0.
