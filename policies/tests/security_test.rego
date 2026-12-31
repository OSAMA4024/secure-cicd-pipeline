package securegate_test

import rego.v1

test_clean_input_allows_release if {
    result := data.securegate.decision with input as {
        "risk_classifications": [],
        "regression_records": []
    }
    result == "ALLOW"
}

test_critical_finding_blocks_release if {
    result := data.securegate.decision with input as {
        "risk_classifications": [{
            "id": "F-001",
            "risk_category": "CRITICAL",
            "status": "Open"
        }],
        "regression_records": []
    }
    result == "BLOCK"
}

test_new_critical_regression_blocks_release if {
    result := data.securegate.decision with input as {
        "risk_classifications": [],
        "regression_records": [{
            "id": "R-001",
            "change_type": "NEW",
            "current_category": "CRITICAL"
        }]
    }
    result == "BLOCK"
}

test_high_finding_requires_approval if {
    result := data.securegate.decision with input as {
        "risk_classifications": [{
            "id": "F-002",
            "risk_category": "HIGH",
            "status": "Open"
        }],
        "regression_records": []
    }
    result == "REQUIRE_APPROVAL"
}

test_incomplete_finding_requires_approval if {
    result := data.securegate.decision with input as {
        "risk_classifications": [{
            "id": "F-003",
            "risk_status": "INCOMPLETE",
            "status": "Open"
        }],
        "regression_records": []
    }
    result == "REQUIRE_APPROVAL"
}

test_new_high_regression_requires_approval if {
    result := data.securegate.decision with input as {
        "risk_classifications": [],
        "regression_records": [{
            "id": "R-002",
            "change_type": "NEW",
            "current_category": "HIGH"
        }]
    }
    result == "REQUIRE_APPROVAL"
}

test_medium_finding_warns if {
    result := data.securegate.decision with input as {
        "risk_classifications": [{
            "id": "F-004",
            "risk_category": "MEDIUM",
            "status": "Open"
        }],
        "regression_records": []
    }
    result == "WARN"
}
