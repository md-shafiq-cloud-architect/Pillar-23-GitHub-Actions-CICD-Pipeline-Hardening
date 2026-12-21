# Topic: Google Cloud Platform Workload Identity Federation Guard
# Keywords/Synonyms: gcp workload identity pool, workloadIdentityUser, google-github-actions/auth
# Cloud, Pillar & Subject: Multi-Cloud (GCP/AWS/GitHub), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [8]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REQUIRED_GCP_ROLE = "roles/iam.workload" + "IdentityUser"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "GcpWorkloadIdentityAudit",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code17/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_gcp_wif_setup(cfg):
    if cfg.get("uses_sa_json_key"):
        raise ValueError("Long-lived GCP Service Account JSON key blocked; use Workload Identity Federation")
    if cfg.get("iam_role") != REQUIRED_GCP_ROLE:
        raise ValueError(f"Service account must bind {REQUIRED_GCP_ROLE}")
    if not cfg.get("attribute_condition"):
        raise ValueError("GCP Workload Identity Provider requires explicit attribute condition")
    return True

def enforce_gcp_wif_policy(cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_gcp_wif_setup(cfg)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code17/gcp-wif-guard"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"role": REQUIRED_GCP_ROLE, "pool": cfg.get("pool_id", "default")}),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "GCP_WIF_VERIFIED", "role": REQUIRED_GCP_ROLE}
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
