# Topic: AWS Production Environment OIDC Subject Scoping Guard
# Keywords/Synonyms: github environment oidc, environment:prod, deployment protection rules, aws oidc
# Cloud, Pillar & Subject: AWS, Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [5]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AwsEnvironmentOidcScopingSSM",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code14/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_environment_oidc_scope(sub_claim, protection_rules_enabled):
    if ":environment:" not in sub_claim:
        raise ValueError("Production OIDC sub claim must scope to :environment:<ENV_NAME>")
    if protection_rules_enabled is not True:
        raise ValueError("GitHub deployment protection rules must be enabled on target environment")
    return True

def enforce_aws_env_oidc_scope(sub_claim, protection_enabled, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_environment_oidc_scope(sub_claim, protection_enabled)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code14/aws-env-oidc-scope"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"scoped_sub": sub_claim, "protected": True}),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "ENV_OIDC_LOCKED", "sub": sub_claim}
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
