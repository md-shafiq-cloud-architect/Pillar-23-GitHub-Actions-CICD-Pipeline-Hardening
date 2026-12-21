# Topic: Azure Entra ID Federated Credentials OIDC Guard
# Keywords/Synonyms: azure oidc, entra id federated credentials, AzureADTokenExchange, azure/login
# Cloud, Pillar & Subject: Multi-Cloud (Azure/AWS/GitHub), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [6]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
AZURE_AUDIENCE = "api://AzureAD" + "TokenExchange"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AzureEntraOidcFederationAudit",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code15/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_azure_oidc_federation(cfg):
    if cfg.get("audience") != AZURE_AUDIENCE:
        raise ValueError(f"Azure OIDC audience must be {AZURE_AUDIENCE}")
    if cfg.get("permissions", {}).get("id-token") != "write":
        raise ValueError("Azure OIDC workflow requires permissions: id-token: write")
    if cfg.get("uses_client_secret"):
        raise ValueError("Long-lived Azure client secret blocked; use federated credentials")
    return True

def enforce_azure_oidc_policy(cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_azure_oidc_federation(cfg)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code15/azure-entra-oidc"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"audience": AZURE_AUDIENCE, "tenant": cfg.get("tenant_id", "locked")}),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "AZURE_OIDC_VERIFIED", "audience": AZURE_AUDIENCE}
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
