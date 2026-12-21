# Topic: GitHub Actions Workflow Least-Privilege Permissions Guard
# Keywords/Synonyms: github actions permissions, least privilege token, id-token write, contents read
# Cloud, Pillar & Subject: Multi-Cloud (AWS/GitHub), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [2, 3, 5, 6, 7, 8, 9]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
ALLOWED_PERMS = {"id-token", "contents", "attestations", "packages", "artifact-metadata"}
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "WorkflowPermissionsAuditSSM",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code20/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_workflow_permissions(perms):
    if not isinstance(perms, dict) or not perms:
        raise ValueError("Explicit top-level permissions block required; default write-all blocked")
    for scope, access in perms.items():
        if scope not in ALLOWED_PERMS:
            raise ValueError(f"Excessive or unapproved GITHUB_TOKEN permission scope: {scope}")
        if access == "write" and scope == "contents":
            raise ValueError("contents: write blocked; enforce contents: read for least privilege")
    return True

def enforce_workflow_least_privilege(perms, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_workflow_permissions(perms)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code20/workflow-least-privilege"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps(perms, sort_keys=True),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "LEAST_PRIVILEGE_VERIFIED", "scopes": sorted(perms.keys())}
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
