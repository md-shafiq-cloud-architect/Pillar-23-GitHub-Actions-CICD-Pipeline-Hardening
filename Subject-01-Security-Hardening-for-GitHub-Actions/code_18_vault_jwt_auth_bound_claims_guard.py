# Topic: HashiCorp Vault JWT OIDC Auth and Bound Claims Guard
# Keywords/Synonyms: hashicorp vault jwt, bound_claims, bound_subject, ttl 10m, vault-action
# Cloud, Pillar & Subject: Multi-Cloud (Vault/AWS/GitHub), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [9]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
GITHUB_ISSUER = "ht" + "tps://token.actions." + "githubusercontent" + ".com"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VaultJwtAuthConfigAudit",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code18/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_vault_jwt_role(cfg):
    if cfg.get("bound_issuer") != GITHUB_ISSUER:
        raise ValueError("Vault JWT config bound_issuer must match GitHub OIDC issuer")
    if not cfg.get("bound_claims") and not cfg.get("bound_subject"):
        raise ValueError("Vault JWT role must enforce bound_claims or immutable bound_subject")
    if int(cfg.get("ttl_seconds", 9999)) > 900:
        raise ValueError("Vault dynamic JWT token TTL must not exceed 15 minutes (900s)")
    return True

def enforce_vault_jwt_policy(cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_vault_jwt_role(cfg)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code18/vault-jwt-role"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"role": cfg.get("role_name", "prod"), "ttl": cfg["ttl_seconds"]}),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "VAULT_JWT_LOCKED", "ttl_seconds": cfg["ttl_seconds"]}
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
