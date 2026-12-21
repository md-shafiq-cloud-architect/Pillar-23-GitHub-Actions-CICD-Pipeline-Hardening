# Topic: Binary Build Provenance Artifact Attestation Guard
# Keywords/Synonyms: actions/attest@v4, build provenance, binary attestation, id-token write, attestations write
# Cloud, Pillar & Subject: Multi-Cloud (AWS/GitHub), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [2]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REQUIRED_PERMS = {"id-token": "write", "contents": "read", "attestations": "write"}
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "BinaryAttestationPolicyStore",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code04/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_binary_attestation_job(job_config):
    perms = job_config.get("permissions", {})
    for key, val in REQUIRED_PERMS.items():
        if perms.get(key) != val:
            raise ValueError(f"Missing required attestation permission: {key}={val}")
    if not job_config.get("attest_action", "").startswith("actions/attest@"):
        raise ValueError("Job must invoke actions/attest@v4 for binary provenance")
    if not job_config.get("subject_path"):
        raise ValueError("Binary attestation requires non-empty subject-path")
    return True

def enforce_binary_provenance(job_config, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_binary_attestation_job(job_config)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code04/binary-provenance"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"subject_path": job_config["subject_path"]}),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "ATTESTATION_READY", "subject": job_config["subject_path"]}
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
