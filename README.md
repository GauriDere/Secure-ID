# SecureID: Intelligent Identity & Access Governance Platform

An enterprise-grade Identity Governance and Administration (IGA) platform inspired by modern cybersecurity and SailPoint IdentityIQ architectures. Built with Python Flask, React, MySQL/SQLite, and a transparent rule-based risk scoring engine.

---

## 🌟 Key Features

1. **Employee Identity Management (Identity Cube)**: Centralized aggregation of employee attributes, assigned roles, manager hierarchies, and connected target applications.
2. **Role-Based Access Control (RBAC)**: Role catalog (Admin, Developer, Finance, HR, Sales, DevOps), permission risk levels, and direct entitlement management.
3. **Intelligent Access Risk Detection Engine**: Transparent, explainable rule-based scoring:
   * **Inactive account:** `+20 points`
   * **Excessive permissions:** `+25 points`
   * **Privileged access:** `+30 points`
   * **Conflicting permissions (SoD):** `+40 points`
   * **Former employee account active (Orphan):** `+50 points`
   * **Featured Sample Analysis:** EMP102 (Alex Rivera) — High Risk (75/100).
4. **Access Certification (Attestation Campaigns)**: Manager reviews with line-by-line entitlement decisions (Approve/Revoke) and automated revocation.
5. **Audit and Compliance Monitoring**: Real-time control monitoring mapped to **ISO/IEC 27001:2022** and **NIST CSF 2.0**, with 1-click CSV audit report exports.
6. **Automated Joiner-Mover-Leaver (JML) Workflow**: Automated birthright provisioning on onboarding, privilege creep prevention on transfer, and zero-trust revocation on departure.
7. **Executive Security Dashboard**: Linx Security-inspired design with application issue heatmap matrix, donut risk gauges, JML lifecycle trend waves, and interactive AI Identity Assistant.

---

## 🚀 Quick Start (Instant Run)

### 1. Run Backend & Frontend (Zero Setup Needed)
```bash
cd backend
python run.py
```
Open **`http://127.0.0.1:5000`** in your browser. The application will start immediately with pre-populated enterprise data!

### Default Credentials
* **Username / Email:** `admin@secureid.local` (or `admin`)
* **Password:** `Admin@1234`
* *(Also available: `manager` / `Manager@1234`, `auditor` / `Auditor@1234`)*

---

## 🗄️ Database Configuration

By default, SecureID uses SQLite for zero-configuration local runs. To connect to an external **MySQL** database:

1. Import the schema script:
   ```bash
   mysql -u root -p < backend/models/schema_mysql.sql
   ```
2. Set environment variables:
   ```bash
   export DB_TYPE=mysql
   export MYSQL_HOST=localhost
   export MYSQL_USER=root
   export MYSQL_PASSWORD=your_password
   export MYSQL_DATABASE=secureid_governance
   ```
