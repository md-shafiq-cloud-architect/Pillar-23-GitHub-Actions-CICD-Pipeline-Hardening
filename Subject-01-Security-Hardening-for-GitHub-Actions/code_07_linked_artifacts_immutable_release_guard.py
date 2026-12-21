# Topic: Linked Artifacts Metadata and Immutable Releases Guard
# Keywords/Synonyms: artifact-metadata write, linked artifacts, immutable releases, release tampering protection
# Cloud, Pillar & Subject: Multi-Cloud (AWS/GitHub), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [2]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ImmutableReleaseGovernanceSSM",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code07/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_release_immutability(release_cfg):
    perms = release_cfg.get("permissions", {})
    if release_cfg.get("link_artifacts") and perms.get("artifact-metadata") != "write":
        raise ValueError("Linked artifacts page requires artifact-metadata: write permission")
    if release_cfg.get("link_artifacts") and release_cfg.get("push_to_registry") is not True:
        raise ValueError("Linked artifacts page requires push-to-registry: true")
    if release_cfg.get("immutable_releases") is not True:
        raise ValueError("Immutable releases must be enabled to block post-publish asset tampering")
    return True

def enforce_immutable_release_policy(release_cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_release_immutability(release_cfg)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code07/immutable-release"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"immutable_releases": True, "linked": bool(release_cfg.get("link_artifacts"))}),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "IMMUTABLE_RELEASE_LOCKED"}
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
