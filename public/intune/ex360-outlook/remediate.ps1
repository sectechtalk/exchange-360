# Exchange 360 > Outlook on this PC: remediation script for the "ex360-outlook" Intune Remediation.
# It does nothing. Some publishing pipelines need a remediate.ps1 next to detect.ps1, and the package is published with
# "Run remediation script" set to No. detect.ps1 always exits 0, so Intune never calls this either way.
exit 0
