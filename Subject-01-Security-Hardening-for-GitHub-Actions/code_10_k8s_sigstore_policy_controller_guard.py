# Topic: Kubernetes Sigstore Policy Controller and TrustRoot Admission Guard
# Keywords/Synonyms: sigstore policy-controller 0.10.5, trust-policies v0.7.0, policy.sigstore.dev/include
# Cloud, Pillar & Subject: Multi-Cloud (AWS/GitHub/K8s), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [4]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "K8sSigstoreAdmissionAudit",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code10/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_k8s_admission_setup(cluster_cfg):
    if float(cluster_cfg.get("k8s_version", "0")) < 1.27:
        raise ValueError("Kubernetes version must be 1.27 or higher")
    if not cluster_cfg.get("policy_enabled") or not cluster_cfg.get("organization"):
        raise ValueError("GitHub TrustRoot policy.enabled=true and policy.organization required")
    labels = cluster_cfg.get("namespace_labels", {})
    if labels.get("policy.sigstore.dev/include") != "true":
        raise ValueError("Target namespace missing label policy.sigstore.dev/include=true")
    return True

def enforce_k8s_sigstore_admission(cluster_cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_k8s_admission_setup(cluster_cfg)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code10/k8s-sigstore-admission"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"org": cluster_cfg["organization"], "controller": "0.10.5"}),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "K8S_ADMISSION_ACTIVE", "org": cluster_cfg["organization"]}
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
