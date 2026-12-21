# Topic: GitHub Actions Lockfile Ownership and Integrity Guard
# Keywords/Synonyms: actions.lock, gh-actions-lock, owner_id, repo_id, repository hijacking prevention
# Cloud, Pillar & Subject: Multi-Cloud (AWS/GitHub), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [1]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LOCKFILE_PATH = ".github/workflows/actions.lock"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "GuardLockfileBaselineSSM",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code02/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def verify_lockfile_ownership(baseline_entries, current_entries):
    if not current_entries:
        raise ValueError(f"Missing or empty lockfile at {LOCKFILE_PATH}")
    for action_key, meta in current_entries.items():
        if len(meta.get("commit", "")) != 40:
            raise ValueError(f"Invalid SHA length in lockfile for {action_key}")
        if action_key in baseline_entries:
            old = baseline_entries[action_key]
            if old.get("owner_id") != meta.get("owner_id") or old.get("repo_id") != meta.get("repo_id"):
                raise ValueError(f"Repository transfer/hijack detected for {action_key}")
    return True

def guard_actions_lockfile(baseline, current, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    verify_lockfile_ownership(baseline, current)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code02/lockfile-baseline"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps(current, sort_keys=True),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"lockfile": LOCKFILE_PATH, "verified_entries": len(current)}
    except ClientError as exc:
        raise RuntimeError(f"Baseline update error: {exc.response['Error']['Code']}")

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    for param_name in reversed(list(CREATED_RESOURCES)):
        try:
            ssm.delete_parameter(Name=param_name)
        except ClientError:
            pass
        CREATED_RESOURCES.remove(param_name)
    return True
