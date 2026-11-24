# SecureID: SailPoint & IGA Interview Mastery Guide

This guide bridges **SecureID** directly with **SailPoint IdentityIQ (IIQ)** and **SailPoint IdentityNow (Identity Security Cloud)**, providing concrete architectural parallels and interview-ready answers.

---

## 1. High-Level Architecture Parallels

| SailPoint Concept | SecureID Architecture | Technical Implementation |
|---|---|---|
| **Identity Cube** | Employee Model & Drawer (`employees`, `employee_roles`, `employee_app_access`) | Aggregates HR authoritative data (job title, dept, manager) with connected downstream application accounts (AWS, SAP, Salesforce, GitHub). |
| **Account Aggregation & Correlation** | Target Application Connectors & DB Mappings | Discovers accounts on target systems and correlates them to authoritative employee identity records via email / employee ID matching. |
| **Joiner-Mover-Leaver (JML)** | `services/jml_engine.py` | Automated lifecycle state machine: provisions birthright access on join, reconciles & de-provisions on move, executes instant zero-trust revocation on leave. |
| **Policy & SoD Engine** | `services/risk_engine.py` | Rule-based engine detecting Segregation of Duties (SoD) toxic pairs, privilege creep, inactive accounts, and orphan accounts. |
| **Access Certification (Attestation)** | `access_reviews` & Campaigns | Manager campaigns requiring line-by-line entitlement reviews (Approve vs Revoke) with automated remediation on revocation. |
| **Audit & Compliance** | `audit_logs` mapped to ISO 27001 & NIST CSF | Immutable event stream tracking actor, IP, timestamps, and regulatory controls (ISO 27001 A.9.2.1, A.9.2.6, NIST PR.AC-1, PR.AC-4). |

---

## 2. Explaining the Rule-Based Risk Engine (Key Differentiator)

### The Scoring Matrix
* **Inactive account (+20 pts):** Account has had no activity or login for > 60 days.
* **Excessive permissions (+25 pts):** Identity holds more than 8 entitlements, exceeding standard departmental baseline.
* **Privileged access (+30 pts):** Identity holds Admin/Root privileges on Critical cloud or financial systems.
* **Conflicting permissions (+40 pts):** Toxic Segregation of Duties combination (e.g. Maker-Checker conflict).
* **Former employee account still active (+50 pts):** Leaver de-provisioning failure where a terminated identity still has active accounts.

### The Spotlight Demo: EMP102 (Alex Rivera)
* **Identity:** EMP102 (Alex Rivera), Lead Infrastructure Engineer
* **Total Risk Score:** 75/100 (High Risk)
* **Detected Issues:**
  1. Excessive permissions: **+25 points** (Holds 8 diverse entitlements across multiple domains)
  2. Privileged access: **+30 points** (Holds AWS Production Cloud Admin)
  3. Inactive account: **+20 points** (Last active > 90 days ago)
* **Recommended Action:** "Review access privileges and investigate account activity."

### Why Rule-Based Beats Black-Box AI in IGA
> **Interview Answer:** *"In enterprise cybersecurity and compliance, governance decisions must be 100% deterministic, audit-defensible, and explainable to regulators (e.g., SOX, ISO 27001, HIPAA). A rule-based risk engine provides exact mathematical transparency (+25 for excessive, +30 for privileged, +20 for dormant) so security auditors and managers know exactly why an identity was flagged and what specific access to revoke."*

---

## 3. Top Interview Questions & Recommended Answers

### Q1: What is "Privilege Creep" and how does SecureID prevent it?
> **Answer:** *"Privilege creep happens when employees transfer between departments (e.g., Engineering to Finance) and receive new departmental permissions without losing their old ones. Over time, they accumulate toxic access. In SecureID, the automated Mover workflow detects department transfers, strips non-conforming previous applications, assigns the new baseline, and automatically queues an Access Certification task for the new manager."*

### Q2: What is Segregation of Duties (SoD) and how is it implemented?
> **Answer:** *"SoD enforces the four-eyes principle (dual control) to prevent financial fraud and operational breaches. In SecureID, the risk engine enforces toxic pair rules. For example, in Finance, an employee cannot possess both `vendor:create` and `payment:approve` (SOD-01). If assigned, the system flags a +40 point Critical risk and provides a 1-click remediation button."*

### Q3: How do you handle Orphan Accounts?
> **Answer:** *"An orphan account is an active target account that belongs to a terminated employee or has no valid manager. In SecureID, the engine correlates employee status with `employee_app_access`. If an employee status is `Terminated` but has active accounts, it flags an immediate +50 point Critical alert (RSK-05) and logs an ISO 27001 A.9.2.6 violation."*
