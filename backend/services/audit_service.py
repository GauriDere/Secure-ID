import json
from database import execute_insert

# Framework control mappings for IGA operations
FRAMEWORK_MAPPINGS = {
    "CREATE_EMPLOYEE": {"iso": "A.9.2.1 User registration", "nist": "PR.AC-1 Identity Management"},
    "UPDATE_EMPLOYEE": {"iso": "A.9.2.1 User registration", "nist": "PR.AC-1 Identity Management"},
    "TERMINATE_EMPLOYEE": {"iso": "A.9.2.6 Removal/adjustment of access", "nist": "PR.AC-4 Access Revocation"},
    "GRANT_ROLE": {"iso": "A.9.2.2 User access provisioning", "nist": "PR.AC-6 Least Privilege"},
    "REVOKE_ROLE": {"iso": "A.9.2.6 Removal/adjustment of access", "nist": "PR.AC-4 Access Revocation"},
    "GRANT_APP_ACCESS": {"iso": "A.9.2.2 User access provisioning", "nist": "PR.AC-6 Least Privilege"},
    "REVOKE_APP_ACCESS": {"iso": "A.9.2.6 Removal/adjustment of access", "nist": "PR.AC-4 Access Revocation"},
    "JML_JOIN": {"iso": "A.9.2.1 User registration", "nist": "PR.AC-1 Automated Onboarding"},
    "JML_MOVE": {"iso": "A.9.2.6 Removal/adjustment of access", "nist": "PR.AC-4 Transfer Governance"},
    "JML_LEAVE": {"iso": "A.9.2.6 Removal/adjustment of access", "nist": "PR.AC-4 Zero-Trust Offboarding"},
    "CERTIFY_APPROVE": {"iso": "A.9.2.5 Review of user access rights", "nist": "PR.AC-4 Periodic Certification"},
    "CERTIFY_REVOKE": {"iso": "A.9.2.5 Review of user access rights", "nist": "PR.AC-4 Entitlement Revocation"},
    "SOD_DETECTED": {"iso": "A.6.1.2 Segregation of duties", "nist": "PR.AC-6 Conflict Detection"},
    "SOD_REMEDIATED": {"iso": "A.6.1.2 Segregation of duties", "nist": "PR.AC-6 Conflict Remediation"},
    "SYSTEM_LOGIN": {"iso": "A.9.4.2 Secure log-on procedures", "nist": "PR.AC-7 Authentication"},
}

def log_audit(actor_id, actor_name, action, target_entity, target_id=None, target_name=None, details=None, ip_address="127.0.0.1"):
    """
    Centralized Audit Logger mapping events to ISO 27001:2022 and NIST CSF 2.0
    """
    mapping = FRAMEWORK_MAPPINGS.get(action, {"iso": "A.12.4.1 Event logging", "nist": "DE.CM-1 Monitoring"})
    
    details_str = details
    if isinstance(details, (dict, list)):
        details_str = json.dumps(details)
        
    sql = """
    INSERT INTO audit_logs (actor_id, actor_name, action, target_entity, target_id, target_name, details, ip_address, iso27001_control, nist_control)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    return execute_insert(sql, (
        str(actor_id or "System"),
        actor_name or "System Administrator",
        action,
        target_entity,
        str(target_id or ""),
        target_name or "",
        details_str or "",
        ip_address or "127.0.0.1",
        mapping["iso"],
        mapping["nist"]
    ))
