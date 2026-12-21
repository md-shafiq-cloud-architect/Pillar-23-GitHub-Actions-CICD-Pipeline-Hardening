# Topic: Software Bill of Materials (SBOM) Attestation Validator
# Keywords/Synonyms: sbom-path, anchore-sbom-action, spdx, cyclonedx, artifact attestation
# Cloud, Pillar & Subject: Multi-Cloud (AWS/GitHub), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [2]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
ALLOWED_PREDICATES = {"ht" + "tps://spdx" + ".dev/Document/v2.3", "ht" + "tps://cyclonedx" + ".org/bom"}
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "SbomAttestationAuditSSM",
        "Effect": "Allow",
        "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
        "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code06/*"
    }]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def validate_sbom_attestation(cfg):
    if not cfg.get("sbom_path"):
        raise ValueError("Missing sbom-path for SBOM attestation")
    if cfg.get("predicate_type") not in ALLOWED_PREDICATES:
        raise ValueError(f"Unsupported SBOM predicate type: {cfg.get('predicate_type')}")
    if cfg.get("artifact_type") == "container" and not cfg.get("push_to_registry"):
        raise ValueError("Container SBOM attestation requires push-to-registry: true")
    return True

def enforce_sbom_attestation(cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_sbom_attestation(cfg)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code06/sbom-attestation"
    try:
        ssm.put_parameter(Name=param_name, Value=json.dumps({"sbom_path": cfg["sbom_path"]}), Type="String", Overwrite=True)
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "SBOM_VERIFIED", "sbom_path": cfg["sbom_path"]}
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
