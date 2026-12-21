# Topic: Local Path Action Migration and Transitive Lock Enforcer
# Keywords/Synonyms: migrate-local-actions, ignore-local-actions, local path action, transitive dependencies
# Cloud, Pillar & Subject: Multi-Cloud (AWS/GitHub), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [1]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "LocalActionMigrationAudit",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code03/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_local_action_migration(action_steps, lockfile_keys):
    for step in action_steps:
        uses_path = step.get("uses", "")
        nested_uses = step.get("nested_uses", [])
        if uses_path.startswith("./"):
            unpinned = [n for n in nested_uses if n not in lockfile_keys]
            if unpinned:
                raise ValueError(f"Unmigrated ./ action has unlocked nested actions: {unpinned}")
        elif not uses_path.startswith("$/") and "@" not in uses_path:
            raise ValueError(f"Invalid action path format: {uses_path}")
    return True

def enforce_local_action_policy(action_steps, lockfile_keys, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_local_action_migration(action_steps, lockfile_keys)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code03/local-migration-state"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"checked_steps": len(action_steps)}),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "MIGRATION_VERIFIED", "steps": len(action_steps)}
    except ClientError as exc:
        raise RuntimeError(f"SSM write failed: {exc.response['Error']['Code']}")

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    for param_name in reversed(list(CREATED_RESOURCES)):
        try:
            ssm.delete_parameter(Name=param_name)
        except ClientError:
            pass
        CREATED_RESOURCES.remove(param_name)
    return True
