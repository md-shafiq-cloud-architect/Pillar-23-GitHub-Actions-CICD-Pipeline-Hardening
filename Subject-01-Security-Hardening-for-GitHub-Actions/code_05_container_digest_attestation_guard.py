# Topic: Container Image SHA256 Digest Attestation Guard
# Keywords/Synonyms: container attestation, sha256 digest, packages write, push-to-registry, ghcr.io
# Cloud, Pillar & Subject: Multi-Cloud (AWS/GitHub), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [2]

import json
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
DIGEST_REGEX = re.compile(r"^sha256:[0-9a-f]{64}$")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ContainerAttestationAudit",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code05/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_container_attestation(cfg):
    perms = cfg.get("permissions", {})
    if perms.get("packages") != "write" or perms.get("attestations") != "write" or perms.get("id-token") != "write":
        raise ValueError("Container attestation requires packages:write, attestations:write, id-token:write")
    subject_name = cfg.get("subject_name", "")
    if ":" in subject_name or not subject_name:
        raise ValueError("subject-name must not contain mutable image tags")
    if not DIGEST_REGEX.match(cfg.get("subject_digest", "")):
        raise ValueError("Invalid or missing sha256 subject-digest")
    if cfg.get("push_to_registry") is not True:
        raise ValueError("push-to-registry must be set to true for container attestations")
    return True

def enforce_container_provenance(cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_container_attestation(cfg)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code05/container-provenance"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"image": cfg["subject_name"], "digest": cfg["subject_digest"]}),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "CONTAINER_ATTESTED", "digest": cfg["subject_digest"]}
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
