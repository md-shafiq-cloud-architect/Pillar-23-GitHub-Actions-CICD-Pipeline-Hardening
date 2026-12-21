# Topic: Kubernetes ClusterImagePolicy Glob Pattern and Exemption Auditor
# Keywords/Synonyms: policy.images, policy.exemptImages, fully-qualified image name, index.docker.io/library
# Cloud, Pillar & Subject: Multi-Cloud (AWS/GitHub/K8s), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [4]

import fnmatch
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "K8sImageGlobPolicyAudit",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code11/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_image_glob_rules(policy_images, exempt_images):
    for pat in policy_images + exempt_images:
        first_seg = pat.split("/")[0]
        if "." not in first_seg and ":" not in first_seg:
            raise ValueError(f"Image glob must use fully-qualified registry domain: {pat}")
    for ex in exempt_images:
        for inc in policy_images:
            if fnmatch.fnmatch(ex.rstrip("*"), inc.rstrip("*")):
                raise ValueError(f"Overlapping policy.images and exemptImages causes auto-reject: {ex}")
    return True

def enforce_k8s_image_globs(policy_images, exempt_images, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_image_glob_rules(policy_images, exempt_images)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code11/k8s-image-globs"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"images": policy_images, "exempt": exempt_images}),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "GLOB_RULES_VALID", "included_count": len(policy_images)}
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
