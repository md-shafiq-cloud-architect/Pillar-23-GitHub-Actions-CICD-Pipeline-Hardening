# Topic: HashiCorp Vault Immediate Self-Token Revocation Guard
# Keywords/Synonyms: exportToken true, revoke-self, if always, VAULT_TOKEN revocation
# Cloud, Pillar & Subject: Multi-Cloud (Vault/AWS/GitHub), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [9]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REVOKE_ENDPOINT_SUFFIX = "/v1/auth/token/" + "revoke-self"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VaultTokenRevocationAudit",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code19/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_vault_revocation_step(cfg):
    if cfg.get("export_token") is not True:
        raise ValueError("hashicorp/vault-action must set exportToken: true for explicit cleanup")
    if cfg.get("revoke_condition") != "always()":
        raise ValueError("Vault revoke-self step must run under if: always() even on job failure")
    if not cfg.get("revoke_path", "").endswith(REVOKE_ENDPOINT_SUFFIX):
        raise ValueError(f"Revocation endpoint must target {REVOKE_ENDPOINT_SUFFIX}")
    return True

def enforce_vault_token_revocation(cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_vault_revocation_step(cfg)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code19/vault-revoke-self"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"revoke_endpoint": REVOKE_ENDPOINT_SUFFIX, "always": True}),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "VAULT_REVOKE_ENFORCED"}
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
