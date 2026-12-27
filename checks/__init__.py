"""Import all check modules so decorators populate the registry."""
from . import (  # noqa: F401
    aws_iam_checks,
    aws_s3_checks,
    aws_cloudtrail_checks,
    aws_monitoring_checks,
    github_checks,
    gws_checks,
    m365_checks,
    manual,
)
