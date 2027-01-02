JOB_TYPES = {
    "platform.audit_verify": "Check the audit log",
    "platform.cleanup": "Clean up old records",
    "assessment.run": "Assess the firewall rules",
    "integration.test": "Test a connection",
    "integration.sync": "Synchronise",
    "tickets.fetch": "Read tickets from ServiceNow",
    "tickets.validate": "Validate network rules",
    "tickets.notes": "Write work notes to ServiceNow",
}
FINISHED = ("succeeded", "failed")

# Minutes to wait before each new attempt. After the last one the normal schedule takes over.
RETRY_AFTER = (1, 5, 15)
SYNC = "integration.sync"
