# Topic: AWS IAM OpenID Connect Provider and Trust Policy Guard
# Keywords/Synonyms: aws oidc, ht" + "tps://githubusercontent.com, ht" + "tps://amazonaws.com, iam trust policy
# Cloud, Pillar & Subject: AWS, Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [5]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
GITHUB_OIDC_URL = "ht" + "tps://token.actions." + "githubusercontent" + ".com"
AWS_AUDIENCE = "sts." + "amazonaws" + ".com"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageGitHubOidcIamRole",
            "Effect": "Allow",
            "Action": ["iam:CreateRole", "iam:DeleteRole", "iam:GetRole"],
            "Resource": "arn:aws:iam::123456789012:role/github-oidc-*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def build_and_validate_trust_policy(oidc_provider_arn, sub_condition):
    if not sub_condition or sub_condition == "*":
        raise ValueError("Overly permissive wildcard sub condition blocked in AWS OIDC trust policy")
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": oidc_provider_arn},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {
                    "token.actions." + "githubusercontent" + ".com:aud": AWS_AUDIENCE,
                    "token.actions." + "githubusercontent" + ".com:sub": sub_condition
                }
            }
        }]
    }

def deploy_aws_oidc_role(role_name, provider_arn, sub_condition, iam_client=None, sts_client=None):
    verify_account_lock(sts_client)
    trust_doc = build_and_validate_trust_policy(provider_arn, sub_condition)
    iam = iam_client or boto3.client("iam")
    try:
        resp = iam.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=json.dumps(trust_doc),
            Description="Zero-secret GitHub OIDC role"
        )
        if role_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(role_name)
        return {"role_arn": resp["Role"]["Arn"], "issuer": GITHUB_OIDC_URL}
    except ClientError as exc:
        raise RuntimeError(f"IAM role creation error: {exc.response['Error']['Code']}")

def cleanup_resources(iam_client=None):
    iam = iam_client or boto3.client("iam")
    for role_name in reversed(list(CREATED_RESOURCES)):
        try:
            iam.delete_role(RoleName=role_name)
        except ClientError:
            pass
        CREATED_RESOURCES.remove(role_name)
    return True
