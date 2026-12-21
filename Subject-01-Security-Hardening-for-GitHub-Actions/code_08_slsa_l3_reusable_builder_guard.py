# Topic: SLSA v1.0 Build Level 3 Reusable Workflow Isolation Guard
# Keywords/Synonyms: slsa level 3, reusable workflow, workflow_call, isolated build provenance
# Cloud, Pillar & Subject: Multi-Cloud (AWS/GitHub), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [3]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
MIN_PERMS = {"attestations": "write", "contents": "read", "id-token": "write"}
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SlsaL3BuilderIsolationSSM",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code08/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_slsa_l3_architecture(caller_cfg, reusable_cfg):
    if caller_cfg.get("inline_build_steps"):
        raise ValueError("SLSA L3 violation: build steps must be isolated inside reusable workflow")
    if not reusable_cfg.get("on_workflow_call"):
        raise ValueError("Reusable workflow must trigger on workflow_call")
    for name, cfg in [("caller", caller_cfg), ("reusable", reusable_cfg)]:
        perms = cfg.get("permissions", {})
        for k, v in MIN_PERMS.items():
            if perms.get(k) != v:
                raise ValueError(f"{name} workflow missing required SLSA L3 permission {k}: {v}")
    return True

def enforce_slsa_l3_builder(caller_cfg, reusable_cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_slsa_l3_architecture(caller_cfg, reusable_cfg)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code08/slsa-l3-isolation"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"slsa_level": "v1.0-L3", "isolated": True}),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "SLSA_L3_COMPLIANT"}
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
