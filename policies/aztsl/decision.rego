package aztsl

import rego.v1

default allow := false
default deny := false
default require_mfa := false
default read_only := false
default allow_with_monitoring := false


default decision := {
    "allow": false,
    "deny": true,
    "require_mfa": false,
    "read_only": false,
    "allow_with_monitoring": false,
    "matched_policies": ["deny_by_default"],
    "obligations": ["log_all"],
}

decision := result if {
    result := {
        "allow": allow,
        "deny": deny,
        "require_mfa": require_mfa,
        "read_only": read_only,
        "allow_with_monitoring": allow_with_monitoring,
        "matched_policies": matched_policies,
        "obligations": obligations,
    }
}

matched_policies := [p | some p in policies] if {
    policies := authentication_policies | role_policies | risk_policies | resource_policies
    count(policies) > 0
}

matched_policies := ["deny_by_default"] if {
    count(authentication_policies) == 0
    not input.auth.authenticated
}

authentication_policies contains "require_authentication" if {
    not input.auth.authenticated
}

authentication_policies contains "require_mfa" if {
    input.auth.authenticated
    not input.auth.mfa_verified
    input.resource.sensitivity in {"CONFIDENTIAL", "RESTRICTED"}
}

role_policies contains "contractor_admin_denied" if {
    "contractor" in input.auth.roles
    startswith(input.resource.path, "/admin")
}

role_policies contains "contractor_write_denied" if {
    "contractor" in input.auth.roles
    input.resource.method in {"POST", "PUT", "PATCH", "DELETE"}
}

role_policies contains "admin_full_access" if {
    "admin" in input.auth.roles
    input.auth.authenticated
}

role_policies contains "employee_hr_read" if {
    "employee" in input.auth.roles
    startswith(input.resource.path, "/hr")
    input.resource.method in {"GET", "HEAD", "OPTIONS"}
}

risk_policies contains "high_risk_step_up" if {
    input.risk.score >= 51
    input.risk.score < 76
    not input.auth.step_up_completed
}

risk_policies contains "critical_risk_block" if {
    input.risk.score >= 76
}

risk_policies contains "medium_risk_restrict_write" if {
    input.risk.score >= 26
    input.risk.score < 51
    input.resource.method in {"POST", "PUT", "PATCH", "DELETE"}
}

resource_policies contains "admin_panel_admin_only" if {
    startswith(input.resource.path, "/admin")
    not "admin" in input.auth.roles
}

resource_policies contains "hr_api_employee_access" if {
    startswith(input.resource.path, "/hr")
    "employee" in input.auth.roles
}

deny if {
    "critical_risk_block" in matched_policies
}

deny if {
    "contractor_admin_denied" in matched_policies
}

deny if {
    "admin_panel_admin_only" in matched_policies
}

deny if {
    not input.auth.authenticated
}

deny if {
    "require_mfa" in matched_policies
}

require_mfa if {
    "high_risk_step_up" in matched_policies
    not deny
}

read_only if {
    "medium_risk_restrict_write" in matched_policies
    not deny
    not require_mfa
}

read_only if {
    "contractor_write_denied" in matched_policies
    not deny
}

allow_with_monitoring if {
    input.risk.score >= 26
    input.risk.score < 51
    input.auth.authenticated
    not deny
    not require_mfa
    not read_only
}

allow if {
    input.auth.authenticated
    not deny
    not require_mfa
    not read_only
}

allow if {
    "admin_full_access" in matched_policies
    not deny
}

obligations contains "log_enhanced" if {
    input.risk.score >= 26
}

obligations contains "log_all" if {
    true
}

obligations contains "limit_methods:GET,HEAD" if {
    read_only
}