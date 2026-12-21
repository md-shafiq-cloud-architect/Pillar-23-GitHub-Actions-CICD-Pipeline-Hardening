# Topic: Docker Hub and Docker Build Cloud OIDC Ruleset Guard
# Keywords/Synonyms: docker oidc, DOCKERHUB_OIDC_CONNECTIONID, docker/login-action, ruleset scopes
# Cloud, Pillar & Subject: Multi-Cloud (Docker/AWS/GitHub), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [7]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
ELIGIBLE_PLANS = {"Docker Business", "Docker Team", "Docker Hardened Images", "Docker Sponsored Open Source"}
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "DockerHubOidcRulesetAudit",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code16/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_docker_oidc_config(cfg):
    if cfg.get("docker_plan") not in ELIGIBLE_PLANS:
        raise ValueError(f"Ineligible Docker org plan for OIDC: {cfg.get('docker_plan')}")
    if not cfg.get("connection_id") or cfg.get("has_static_password"):
        raise ValueError("Docker OIDC requires DOCKERHUB_OIDC_CONNECTIONID and zero static passwords")
    if cfg.get("scope") not in {"read", "write"}:
        raise ValueError("Docker OIDC ruleset scope must be strictly read or write")
    return True

def enforce_docker_oidc_ruleset(cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_docker_oidc_config(cfg)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code16/docker-oidc-ruleset"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"org": cfg.get("docker_org"), "scope": cfg["scope"]}),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "DOCKER_OIDC_ENFORCED", "scope": cfg["scope"]}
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
