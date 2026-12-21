# Topic: Immutable OIDC Subject Claim and Dependabot Event Guard
# Keywords/Synonyms: immutable subject claims, owner_id, repo_id, july 15 2026, dependabot event_name
# Cloud, Pillar & Subject: Multi-Cloud (AWS/Azure/GCP/GitHub), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [5, 6, 7, 8, 9]

import json
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
IMMUTABLE_SUB_REGEX = re.compile(r"^repo:[a-zA-Z0-9_.-]+@[0-9]+/[a-zA-Z0-9_.-]+@[0-9]+:.+$")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ImmutableOidcSubjectAudit",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code12/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_oidc_subject_and_events(sub_claim, allowed_events, post_july_2026=True):
    if post_july_2026 and not IMMUTABLE_SUB_REGEX.match(sub_claim):
        raise ValueError(f"Post-July 15 2026 repo requires immutable owner_id/repo_id sub claim: {sub_claim}")
    if "*" in allowed_events or not allowed_events:
        raise ValueError("Explicit event_name allowlist required to prevent Dependabot event spoofing")
    return True

def enforce_immutable_oidc_claim(sub_claim, allowed_events, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_oidc_subject_and_events(sub_claim, allowed_events, post_july_2026=True)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code12/immutable-oidc-sub"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"sub": sub_claim, "events": allowed_events}),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "IMMUTABLE_SUB_ENFORCED", "sub": sub_claim}
    except ClientError as exc:
        raise RuntimeError(f"SSM error: {exc.response['Error']['Code']}")

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    for param_name in reversed(list(CREATED_RESOURCES)):
        try:
            ssm.delete_parameter(Name=param_name)
        except ClientError:
            pass
        CREATED_RESOURCES.remove(param_name)
    return True
