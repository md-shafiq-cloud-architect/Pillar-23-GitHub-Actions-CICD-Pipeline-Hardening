# Topic: GitHub Actions Full Commit SHA Pinning Auditor
# Keywords/Synonyms: github actions, commit sha pinning, supply chain security, unpinned tags, aws ssm parameter
# Cloud, Pillar & Subject: Multi-Cloud (AWS/GitHub), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [1]

import json
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
SHA_REGEX = re.compile(r"^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_./-]+@[0-9a-f]{40}$")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceShaPinAuditParamStore",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code01/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_workflow_action_pins(uses_list):
    if not uses_list:
        raise ValueError("Workflow uses list cannot be empty")
    for ref in uses_list:
        if ref.startswith("./") or ref.startswith("$/"):
            continue
        if not SHA_REGEX.match(ref):
            raise ValueError(f"Unpinned mutable action tag blocked: {ref}")
    return True

def enforce_sha_pin_policy(uses_list, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_workflow_action_pins(uses_list)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code01/verified-uses"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"verified_actions": uses_list}),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "ENFORCED", "count": len(uses_list)}
    except ClientError as exc:
        raise RuntimeError(f"SSM audit persistence failed: {exc.response['Error']['Code']}")

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    for param_name in reversed(list(CREATED_RESOURCES)):
        try:
            ssm.delete_parameter(Name=param_name)
        except ClientError:
            pass
        CREATED_RESOURCES.remove(param_name)
    return True
