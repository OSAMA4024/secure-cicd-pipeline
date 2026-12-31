package securegate

default decision = "ALLOW"

deny[msg] {
  some finding in input.risk_classifications
  finding.risk_category == "CRITICAL"
  finding.status != "Resolved"
  msg := sprintf("Critical finding %v blocks release", [finding.id])
}

deny[msg] {
  some finding in input.regression_records
  finding.change_type == "NEW"
  finding.current_category == "CRITICAL"
  msg := sprintf("New critical regression %v blocks release", [finding.id])
}

require_approval[msg] {
  some finding in input.risk_classifications
  finding.risk_category == "HIGH"
  finding.status != "Resolved"
  msg := sprintf("High finding %v requires approval", [finding.id])
}

require_approval[msg] {
  some finding in input.risk_classifications
  finding.risk_status == "INCOMPLETE"
  finding.status != "Resolved"
  msg := sprintf("Incomplete risk enrichment requires approval for finding %v", [finding.id])
}

require_approval[msg] {
  some finding in input.regression_records
  finding.change_type == "NEW"
  finding.current_category == "HIGH"
  msg := sprintf("New high regression %v requires approval", [finding.id])
}

warn[msg] {
  some finding in input.risk_classifications
  finding.risk_category == "MEDIUM"
  finding.status != "Resolved"
  msg := sprintf("Medium finding %v produces a warning", [finding.id])
}

decision = "BLOCK" {
  count(deny) > 0
}

decision = "REQUIRE_APPROVAL" {
  count(deny) == 0
  count(require_approval) > 0
}

decision = "WARN" {
  count(deny) == 0
  count(require_approval) == 0
  count(warn) > 0
}

violations := deny
warnings := warn
explanations := require_approval
