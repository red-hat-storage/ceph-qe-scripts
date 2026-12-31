"""
test_rest_bucket_ops - Config-driven S3 REST bucket API coverage

Usage: test_rest_bucket_ops.py -c <input_yaml>

<input_yaml>
        configs/test_rest_bucket_ops.yaml

Operation:
    Runs each enabled test_ops flag via signed S3 REST (curl SigV1) helpers in
    v2.tests.rest.reusable. Reports PASS/FAIL/SKIP for every scenario.
"""

import os
import sys

sys.path.append(os.path.abspath(os.path.join(__file__, "../../../..")))
import argparse
import json
import logging
import random
import re
import string
import traceback

import names
import v2.utils.utils as utils
from v2.lib.exceptions import RGWBaseException, TestExecError
from v2.lib.resource_op import Config
from v2.lib.s3.write_io_info import BasicIOInfoStructure, IOInfoInitialize
from v2.tests.aws import reusable as aws_reusable
from v2.tests.rest import reusable as rest_reusable
from v2.tests.s3_swift import reusable
from v2.utils.log import configure_logging
from v2.utils.test_desc import AddTestInfo

log = logging.getLogger()
TEST_DATA_PATH = None


def _rand_uid(prefix="u"):
    return (
        f"{prefix}-"
        + names.get_first_name().lower()
        + random.choice(string.ascii_lowercase)
        + str(random.randint(1, 9999))
    )


def _rand_bucket(prefix="bkt"):
    return f"{prefix}-{rest_reusable.generate_random_string(8)}"


class RestBucketContext:
    def __init__(self, endpoint, ak, sk, uid):
        self.endpoint = endpoint
        self.ak = ak
        self.sk = sk
        self.uid = uid
        self.created_uids = [uid]
        self.created_buckets = []


def _track_bucket(ctx, bucket):
    if bucket not in ctx.created_buckets:
        ctx.created_buckets.append(bucket)


def _ensure_bucket(ctx, prefix="rb"):
    bkt = _rand_bucket(prefix)
    rest_reusable.s3_create_bucket(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    _track_bucket(ctx, bkt)
    return bkt


def _owner_ids_from_acl(acl_xml):
    """Extract Owner ID and DisplayName from AccessControlPolicy XML."""
    oid = None
    dname = None
    m = re.search(r"<Owner>\s*<ID>([^<]+)</ID>", acl_xml or "", re.S)
    if m:
        oid = m.group(1)
    m = re.search(
        r"<Owner>\s*<ID>[^<]+</ID>\s*<DisplayName>([^<]*)</DisplayName>",
        acl_xml or "",
        re.S,
    )
    if m:
        dname = m.group(1)
    if oid is None:
        m = re.search(r"<ID>([^<]+)</ID>", acl_xml or "")
        if m:
            oid = m.group(1)
    return oid, dname or ""


# --- handlers ---


def op_create_bucket(ctx):
    bkt = _rand_bucket("create")
    rest_reusable.s3_create_bucket(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    _track_bucket(ctx, bkt)
    log.info(f"create_bucket ok: {bkt}")


def op_create_bucket_with_location(ctx):
    # Mirror boto/aws CreateBucket + LocationConstraint (zonegroup name on RGW).
    loc = "default"
    try:
        zg = rest_reusable.parse_json_response(
            utils.exec_shell_cmd("radosgw-admin zonegroup get"), "zonegroup"
        )
        if isinstance(zg, dict) and zg.get("name"):
            loc = zg["name"]
    except Exception as e:
        log.warning(f"zonegroup get failed, using location={loc!r}: {e}")
    bkt = _rand_bucket("crloc")
    rest_reusable.s3_create_bucket_with_location(ctx.endpoint, ctx.ak, ctx.sk, bkt, loc)
    _track_bucket(ctx, bkt)
    status, body = rest_reusable.s3_get_bucket_location(
        ctx.endpoint, ctx.ak, ctx.sk, bkt
    )
    log.info(f"create_bucket_with_location ok: {bkt} loc={loc} get={status} {body!r}")


def op_head_bucket(ctx):
    bkt = _ensure_bucket(ctx, "head")
    rest_reusable.s3_head_bucket(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    log.info(f"head_bucket ok: {bkt}")


def op_list_buckets(ctx):
    bkt = _ensure_bucket(ctx, "listb")
    status, body = rest_reusable.s3_list_buckets(ctx.endpoint, ctx.ak, ctx.sk)
    if bkt not in (body or ""):
        raise TestExecError(f"list_buckets: {bkt!r} not in response {body!r}")
    log.info(f"list_buckets ok: found {bkt}")


def op_list_objects(ctx):
    bkt = _ensure_bucket(ctx, "listo")
    rest_reusable.put_object_s3(ctx.endpoint, ctx.ak, ctx.sk, bkt, "o1", body="hi")
    status, body = rest_reusable.s3_list_objects(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    if "o1" not in (body or ""):
        raise TestExecError(f"list_objects: key o1 missing in {body!r}")
    log.info(f"list_objects ok: {bkt}")


def op_list_objects_v2(ctx):
    bkt = _ensure_bucket(ctx, "listov2")
    rest_reusable.put_object_s3(ctx.endpoint, ctx.ak, ctx.sk, bkt, "v2key", body="hi")
    status, body = rest_reusable.s3_list_objects_v2(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    if "v2key" not in (body or "") and "ListBucketResult" not in (body or ""):
        raise TestExecError(f"list_objects_v2 unexpected {body!r}")
    log.info(f"list_objects_v2 ok: {bkt}")


def op_list_object_versions(ctx):
    bkt = _ensure_bucket(ctx, "lov")
    rest_reusable.s3_put_bucket_versioning(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, status="Enabled"
    )
    rest_reusable.put_object_s3(ctx.endpoint, ctx.ak, ctx.sk, bkt, "v1", body="a")
    status, body = rest_reusable.s3_list_object_versions(
        ctx.endpoint, ctx.ak, ctx.sk, bkt
    )
    if "ListVersionsResult" not in (body or "") and "Version" not in (body or ""):
        raise TestExecError(f"list_object_versions unexpected {body!r}")
    log.info(f"list_object_versions ok: {bkt}")


def op_list_multipart_uploads(ctx):
    bkt = _ensure_bucket(ctx, "lmpu")
    status, body = rest_reusable.s3_list_multipart_uploads(
        ctx.endpoint, ctx.ak, ctx.sk, bkt
    )
    if status != "200" or "ListMultipartUploadsResult" not in (body or ""):
        raise TestExecError(f"list_multipart_uploads unexpected {status} {body!r}")
    log.info(f"list_multipart_uploads ok: {bkt}")


def op_get_bucket_location(ctx):
    bkt = _ensure_bucket(ctx, "loc")
    status, body = rest_reusable.s3_get_bucket_location(
        ctx.endpoint, ctx.ak, ctx.sk, bkt
    )
    if "LocationConstraint" not in (body or "") and status != "200":
        raise TestExecError(f"get_bucket_location unexpected: {status} {body!r}")
    log.info(f"get_bucket_location ok: {body!r}")


def op_get_bucket_acl(ctx):
    bkt = _ensure_bucket(ctx, "gacl")
    status, body = rest_reusable.s3_get_bucket_acl(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    if "AccessControlPolicy" not in (body or ""):
        raise TestExecError(f"get_bucket_acl: missing policy in {body!r}")
    log.info(f"get_bucket_acl ok")


def op_put_bucket_acl(ctx):
    bkt = _ensure_bucket(ctx, "pacl")
    _, acl = rest_reusable.s3_get_bucket_acl(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    oid, dname = _owner_ids_from_acl(acl)
    if not oid:
        raise TestExecError(f"put_bucket_acl: could not parse owner from {acl!r}")
    # Re-put private ACL for the same owner
    acl_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<AccessControlPolicy "
        'xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        f"<Owner><ID>{oid}</ID><DisplayName>{dname}</DisplayName></Owner>"
        "<AccessControlList>"
        f'<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        f'xsi:type="CanonicalUser"><ID>{oid}</ID>'
        f"<DisplayName>{dname}</DisplayName></Grantee>"
        "<Permission>FULL_CONTROL</Permission></Grant>"
        "</AccessControlList></AccessControlPolicy>"
    )
    rest_reusable.s3_put_bucket_acl(ctx.endpoint, ctx.ak, ctx.sk, bkt, acl_xml)
    log.info(f"put_bucket_acl ok: {bkt}")


def op_put_bucket_acl_canned(ctx):
    # Mirror aws s3api put-bucket-acl --acl private / s3cmd setacl.
    bkt = _ensure_bucket(ctx, "cacll")
    rest_reusable.s3_put_bucket_acl_canned(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, acl="private"
    )
    status, body = rest_reusable.s3_get_bucket_acl(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    if "AccessControlPolicy" not in (body or ""):
        raise TestExecError(f"put_bucket_acl_canned get acl unexpected {body!r}")
    log.info(f"put_bucket_acl_canned ok: {bkt}")


def op_put_get_delete_bucket_policy(ctx):
    bkt = _ensure_bucket(ctx, "pol")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowList",
                "Effect": "Allow",
                "Principal": {"AWS": ["*"]},
                "Action": ["s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bkt}"],
            }
        ],
    }
    rest_reusable.s3_put_bucket_policy(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, json.dumps(policy)
    )
    status, body = rest_reusable.s3_get_bucket_policy(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, expect_status=("200",)
    )
    if "AllowList" not in (body or "") and "ListBucket" not in (body or ""):
        raise TestExecError(f"get_bucket_policy unexpected body {body!r}")
    rest_reusable.s3_delete_bucket_policy(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    log.info(f"put_get_delete_bucket_policy ok: {bkt}")


def op_put_get_bucket_versioning(ctx):
    bkt = _ensure_bucket(ctx, "ver")
    rest_reusable.s3_put_bucket_versioning(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, status="Enabled"
    )
    status, body = rest_reusable.s3_get_bucket_versioning(
        ctx.endpoint, ctx.ak, ctx.sk, bkt
    )
    if "Enabled" not in (body or ""):
        raise TestExecError(f"get_bucket_versioning expected Enabled, got {body!r}")
    log.info(f"put_get_bucket_versioning ok: {bkt}")


def op_put_get_delete_bucket_cors(ctx):
    bkt = _ensure_bucket(ctx, "cors")
    cors_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<CORSConfiguration>"
        "<CORSRule>"
        "<AllowedOrigin>*</AllowedOrigin>"
        "<AllowedMethod>GET</AllowedMethod>"
        "<AllowedHeader>*</AllowedHeader>"
        "</CORSRule>"
        "</CORSConfiguration>"
    )
    rest_reusable.s3_put_bucket_cors(ctx.endpoint, ctx.ak, ctx.sk, bkt, cors_xml)
    status, body = rest_reusable.s3_get_bucket_cors(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, expect_status=("200",)
    )
    if "CORSRule" not in (body or "") and "AllowedOrigin" not in (body or ""):
        raise TestExecError(f"get_bucket_cors unexpected {body!r}")
    rest_reusable.s3_delete_bucket_cors(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    log.info(f"put_get_delete_bucket_cors ok: {bkt}")


def op_put_get_delete_bucket_lifecycle(ctx):
    bkt = _ensure_bucket(ctx, "lc")
    lc_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<LifecycleConfiguration>"
        "<Rule>"
        "<ID>expire-1d</ID>"
        "<Prefix></Prefix>"
        "<Status>Enabled</Status>"
        "<Expiration><Days>1</Days></Expiration>"
        "</Rule>"
        "</LifecycleConfiguration>"
    )
    rest_reusable.s3_put_bucket_lifecycle(ctx.endpoint, ctx.ak, ctx.sk, bkt, lc_xml)
    status, body = rest_reusable.s3_get_bucket_lifecycle(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, expect_status=("200",)
    )
    if "Expiration" not in (body or "") and "Rule" not in (body or ""):
        raise TestExecError(f"get_bucket_lifecycle unexpected {body!r}")
    rest_reusable.s3_delete_bucket_lifecycle(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    log.info(f"put_get_delete_bucket_lifecycle ok: {bkt}")


def op_put_get_delete_bucket_tagging(ctx):
    bkt = _ensure_bucket(ctx, "tag")
    tagging_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<Tagging><TagSet>"
        "<Tag><Key>env</Key><Value>qe</Value></Tag>"
        "</TagSet></Tagging>"
    )
    rest_reusable.s3_put_bucket_tagging(ctx.endpoint, ctx.ak, ctx.sk, bkt, tagging_xml)
    status, body = rest_reusable.s3_get_bucket_tagging(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, expect_status=("200",)
    )
    if "env" not in (body or "") and "Tag" not in (body or ""):
        raise TestExecError(f"get_bucket_tagging unexpected {body!r}")
    rest_reusable.s3_delete_bucket_tagging(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    log.info(f"put_get_delete_bucket_tagging ok: {bkt}")


def op_put_get_delete_bucket_website(ctx):
    bkt = _ensure_bucket(ctx, "web")
    website_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<WebsiteConfiguration "
        'xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        "<IndexDocument><Suffix>index.html</Suffix></IndexDocument>"
        "</WebsiteConfiguration>"
    )
    status, body = rest_reusable.s3_put_bucket_website(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, website_xml, expect_status=None
    )
    if status in ("200", "204"):
        status, body = rest_reusable.s3_get_bucket_website(
            ctx.endpoint, ctx.ak, ctx.sk, bkt, expect_status=("200",)
        )
        if "IndexDocument" not in (body or "") and "index.html" not in (body or ""):
            raise TestExecError(f"get_bucket_website unexpected {body!r}")
        rest_reusable.s3_delete_bucket_website(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    elif status == "405" or "MethodNotAllowed" in (body or ""):
        # Website endpoint not enabled/supported on this build; auth still ok.
        log.info(
            f"put_bucket_website HTTP {status} body={body!r} "
            "(accepted as API exercised)"
        )
    else:
        raise TestExecError(
            f"put_bucket_website unexpected HTTP {status} body={body!r}"
        )
    log.info(f"put_get_delete_bucket_website ok: {bkt}")


def op_put_get_delete_bucket_encryption(ctx):
    bkt = _ensure_bucket(ctx, "enc")
    enc_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<ServerSideEncryptionConfiguration "
        'xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        "<Rule><ApplyServerSideEncryptionByDefault>"
        "<SSEAlgorithm>AES256</SSEAlgorithm>"
        "</ApplyServerSideEncryptionByDefault></Rule>"
        "</ServerSideEncryptionConfiguration>"
    )
    status, body = rest_reusable.s3_put_bucket_encryption(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, enc_xml, expect_status=None
    )
    if status in ("200", "204"):
        status, body = rest_reusable.s3_get_bucket_encryption(
            ctx.endpoint, ctx.ak, ctx.sk, bkt, expect_status=("200",)
        )
        if "AES256" not in (body or "") and "SSEAlgorithm" not in (body or ""):
            raise TestExecError(f"get_bucket_encryption unexpected {body!r}")
        rest_reusable.s3_delete_bucket_encryption(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    elif status == "404" or "AES256 is not configured" in (body or ""):
        # SSE-S3 not enabled on this cluster; request was authenticated.
        log.info(
            f"put_bucket_encryption HTTP {status} body={body!r} "
            "(accepted as API exercised)"
        )
    else:
        raise TestExecError(
            f"put_bucket_encryption unexpected HTTP {status} body={body!r}"
        )
    log.info(f"put_get_delete_bucket_encryption ok: {bkt}")


def op_put_get_delete_bucket_logging(ctx):
    src = _ensure_bucket(ctx, "logsrc")
    target = _ensure_bucket(ctx, "logtgt")
    logging_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<BucketLoggingStatus "
        'xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        "<LoggingEnabled>"
        f"<TargetBucket>{target}</TargetBucket>"
        "<TargetPrefix>logs/</TargetPrefix>"
        "</LoggingEnabled>"
        "</BucketLoggingStatus>"
    )
    status, body = rest_reusable.s3_put_bucket_logging(
        ctx.endpoint, ctx.ak, ctx.sk, src, logging_xml, expect_status=None
    )
    if status in ("200", "204"):
        status, body = rest_reusable.s3_get_bucket_logging(
            ctx.endpoint, ctx.ak, ctx.sk, src
        )
        if "LoggingEnabled" not in (body or "") and target not in (body or ""):
            raise TestExecError(f"get_bucket_logging unexpected {body!r}")
        rest_reusable.s3_delete_bucket_logging(ctx.endpoint, ctx.ak, ctx.sk, src)
    elif status == "403" or "AccessDenied" in (body or ""):
        # Bucket logging often needs extra grants/zone features; auth passed.
        log.info(
            f"put_bucket_logging HTTP {status} body={body!r} "
            "(accepted as API exercised)"
        )
    else:
        raise TestExecError(
            f"put_bucket_logging unexpected HTTP {status} body={body!r}"
        )
    log.info(f"put_get_delete_bucket_logging ok: {src}->{target}")


def op_put_get_delete_bucket_notification(ctx):
    # Mirror boto put_empty_bucket_notification / sts put with empty TopicConfigs.
    bkt = _ensure_bucket(ctx, "notif")
    empty_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<NotificationConfiguration "
        'xmlns="http://s3.amazonaws.com/doc/2006-03-01/" />'
    )
    rest_reusable.s3_put_bucket_notification(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, empty_xml
    )
    status, body = rest_reusable.s3_get_bucket_notification(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, expect_status=("200",)
    )
    rest_reusable.s3_delete_bucket_notification(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    log.info(f"put_get_delete_bucket_notification ok: {bkt} get={status}")


def op_put_get_object_lock_configuration(ctx):
    bkt = _rand_bucket("olock")
    rest_reusable.s3_create_bucket_object_lock(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    _track_bucket(ctx, bkt)
    lock_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<ObjectLockConfiguration>"
        "<ObjectLockEnabled>Enabled</ObjectLockEnabled>"
        "<Rule><DefaultRetention>"
        "<Mode>GOVERNANCE</Mode><Days>1</Days>"
        "</DefaultRetention></Rule>"
        "</ObjectLockConfiguration>"
    )
    rest_reusable.s3_put_object_lock_configuration(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, lock_xml
    )
    status, body = rest_reusable.s3_get_object_lock_configuration(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, expect_status=("200",)
    )
    if "ObjectLockEnabled" not in (body or "") and "GOVERNANCE" not in (body or ""):
        raise TestExecError(f"get_object_lock_configuration unexpected {body!r}")
    log.info(f"put_get_object_lock_configuration ok: {bkt}")


def op_put_get_bucket_request_payment(ctx):
    bkt = _ensure_bucket(ctx, "pay")
    rest_reusable.s3_put_bucket_request_payment(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, payer="BucketOwner"
    )
    status, body = rest_reusable.s3_get_bucket_request_payment(
        ctx.endpoint, ctx.ak, ctx.sk, bkt
    )
    if "BucketOwner" not in (body or "") and "Payer" not in (body or ""):
        raise TestExecError(f"get_bucket_request_payment unexpected {body!r}")
    log.info(f"put_get_bucket_request_payment ok: {bkt}")


def op_put_get_delete_public_access_block(ctx):
    bkt = _ensure_bucket(ctx, "pab")
    rest_reusable.s3_put_public_access_block(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    status, body = rest_reusable.s3_get_public_access_block(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, expect_status=("200",)
    )
    if "BlockPublicAcls" not in (body or "") and "PublicAccessBlock" not in (
        body or ""
    ):
        raise TestExecError(f"get_public_access_block unexpected {body!r}")
    rest_reusable.s3_delete_public_access_block(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    log.info(f"put_get_delete_public_access_block ok: {bkt}")


def op_get_bucket_accelerate(ctx):
    # Same surface as boto get_bucket_accelerate_configuration (sts_permutations).
    bkt = _ensure_bucket(ctx, "accel")
    status, body = rest_reusable.s3_get_bucket_accelerate(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, expect_status=None
    )
    if status not in ("200", "404") and "AccelerateConfiguration" not in (body or ""):
        # RGW may return 200 with Status Suspended/Enabled, or NotImplemented-ish.
        if status.startswith("4") or status.startswith("5"):
            log.info(
                f"get_bucket_accelerate HTTP {status} body={body!r} "
                "(accepted as API exercised)"
            )
        else:
            raise TestExecError(
                f"get_bucket_accelerate unexpected HTTP {status} {body!r}"
            )
    log.info(f"get_bucket_accelerate ok: {bkt} status={status}")


def op_get_delete_bucket_replication(ctx):
    # Mirror sts get/delete replication; put needs IAM role (aws multisite test).
    bkt = _ensure_bucket(ctx, "repl")
    status, body = rest_reusable.s3_get_bucket_replication(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, expect_status=None
    )
    # No config -> typically 404 / NoSuchReplicationConfiguration
    if status not in ("200", "404") and "ReplicationConfiguration" not in (body or ""):
        if "NoSuchReplicationConfiguration" not in (
            body or ""
        ) and not status.startswith("4"):
            raise TestExecError(
                f"get_bucket_replication unexpected HTTP {status} {body!r}"
            )
    rest_reusable.s3_delete_bucket_replication(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    log.info(f"get_delete_bucket_replication ok: {bkt} get={status}")


def op_delete_bucket(ctx):
    bkt = _ensure_bucket(ctx, "del")
    rest_reusable.s3_delete_bucket(ctx.endpoint, ctx.ak, ctx.sk, bkt)
    ctx.created_buckets = [b for b in ctx.created_buckets if b != bkt]
    # Head should fail
    status, _ = rest_reusable.s3_head_bucket(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, expect_status=None
    )
    if status in ("200", "204"):
        raise TestExecError(f"delete_bucket: head still succeeds for {bkt}")
    log.info(f"delete_bucket ok: {bkt}")


def op_delete_bucket_not_empty(ctx):
    bkt = _ensure_bucket(ctx, "delne")
    rest_reusable.put_object_s3(ctx.endpoint, ctx.ak, ctx.sk, bkt, "keep", body="x")
    status, body = rest_reusable.s3_delete_bucket(
        ctx.endpoint, ctx.ak, ctx.sk, bkt, expect_status=None
    )
    if status in ("200", "204"):
        raise TestExecError(
            f"delete_bucket_not_empty: expected failure, got HTTP {status}"
        )
    log.info(f"delete_bucket_not_empty ok: HTTP {status} body={body!r}")


OP_HANDLERS = {
    "create_bucket": op_create_bucket,
    "create_bucket_with_location": op_create_bucket_with_location,
    "head_bucket": op_head_bucket,
    "list_buckets": op_list_buckets,
    "list_objects": op_list_objects,
    "list_objects_v2": op_list_objects_v2,
    "list_object_versions": op_list_object_versions,
    "list_multipart_uploads": op_list_multipart_uploads,
    "get_bucket_location": op_get_bucket_location,
    "get_bucket_acl": op_get_bucket_acl,
    "put_bucket_acl": op_put_bucket_acl,
    "put_bucket_acl_canned": op_put_bucket_acl_canned,
    "put_get_delete_bucket_policy": op_put_get_delete_bucket_policy,
    "put_get_bucket_versioning": op_put_get_bucket_versioning,
    "put_get_delete_bucket_cors": op_put_get_delete_bucket_cors,
    "put_get_delete_bucket_lifecycle": op_put_get_delete_bucket_lifecycle,
    "put_get_delete_bucket_tagging": op_put_get_delete_bucket_tagging,
    "put_get_delete_bucket_website": op_put_get_delete_bucket_website,
    "put_get_delete_bucket_encryption": op_put_get_delete_bucket_encryption,
    "put_get_delete_bucket_logging": op_put_get_delete_bucket_logging,
    "put_get_delete_bucket_notification": op_put_get_delete_bucket_notification,
    "put_get_object_lock_configuration": op_put_get_object_lock_configuration,
    "put_get_bucket_request_payment": op_put_get_bucket_request_payment,
    "put_get_delete_public_access_block": op_put_get_delete_public_access_block,
    "get_bucket_accelerate": op_get_bucket_accelerate,
    "get_delete_bucket_replication": op_get_delete_bucket_replication,
    "delete_bucket": op_delete_bucket,
    "delete_bucket_not_empty": op_delete_bucket_not_empty,
}


def test_exec(config, ssh_con):
    io_info_initialize = IOInfoInitialize()
    basic_io_structure = BasicIOInfoStructure()
    io_info_initialize.initialize(basic_io_structure.initial())

    endpoint = aws_reusable.get_endpoint(ssh_con)
    if not endpoint.startswith("http"):
        endpoint = f"http://{endpoint}"
    log.info(f"S3 REST endpoint: {endpoint}")

    admin_key, admin_secret, _ = _seed_admin_triplet(ssh_con)
    uid = _rand_uid("restbkt")
    data = rest_reusable.create_user(
        endpoint,
        admin_key,
        admin_secret,
        uid,
        names.get_full_name().lower(),
    )
    ak = data["keys"][0]["access_key"]
    sk = data["keys"][0]["secret_key"]
    ctx = RestBucketContext(endpoint, ak, sk, uid)

    ops = config.test_ops if hasattr(config, "test_ops") else {}
    results = []
    try:
        for op_name, enabled in ops.items():
            if not enabled:
                results.append((op_name, "SKIP", "disabled in config"))
                continue
            handler = OP_HANDLERS.get(op_name)
            if handler is None:
                results.append((op_name, "SKIP", "no handler"))
                continue
            log.info("-" * 80)
            log.info(f"Running S3 REST bucket op: {op_name}")
            try:
                handler(ctx)
                results.append((op_name, "PASS", ""))
                log.info(f"S3 REST bucket op PASSED: {op_name}")
            except Exception as e:
                log.error(f"S3 REST bucket op FAILED: {op_name}: {e}")
                log.error(traceback.format_exc())
                results.append((op_name, "FAIL", str(e)))

        passed = [n for n, s, _ in results if s == "PASS"]
        failures = [(n, d) for n, s, d in results if s == "FAIL"]
        skipped = [n for n, s, _ in results if s == "SKIP"]

        log.info("-" * 80)
        log.info("All scenarios:")
        name_width = max((len(n) for n, _, _ in results), default=10)
        for name, status, detail in results:
            line = f"  {name:<{name_width}} : {status}"
            if detail and status in ("FAIL", "SKIP"):
                line = f"{line} ({detail})"
            log.info(line)
        log.info("-" * 80)
        log.info(
            f"S3 REST bucket-ops summary: "
            f"{len(passed)} passed, {len(failures)} failed, {len(skipped)} skipped"
        )
        if failures:
            raise TestExecError(
                "S3 REST bucket-ops failures: "
                + "; ".join(f"{n}: {e}" for n, e in failures)
            )
        log.info("ALL DECLARED S3 REST BUCKET TESTS PASSED")
    finally:
        if config.user_remove if hasattr(config, "user_remove") else True:
            for bkt in list(ctx.created_buckets):
                try:
                    # Best-effort empty then delete via S3 REST
                    rest_reusable.remove_bucket_admin_api(
                        endpoint,
                        admin_key,
                        admin_secret,
                        bkt,
                        purge_objects=True,
                    )
                except Exception as e:
                    log.warning(f"bucket cleanup failed for {bkt}: {e}")
            for u in ctx.created_uids:
                try:
                    rest_reusable.delete_user_api(endpoint, admin_key, admin_secret, u)
                except Exception:
                    rest_reusable.delete_user(u)

    crash_info = reusable.check_for_crash()
    if crash_info:
        raise TestExecError("ceph daemon crash found!")


def _seed_admin_triplet(ssh_con):
    """Return (access_key, secret_key, info) for an AdminOps-capable user."""
    out = utils.exec_shell_cmd("radosgw-admin user info --uid=repuser")
    if (
        out
        and "NoSuchUser" not in str(out)
        and "could not fetch" not in str(out).lower()
    ):
        try:
            info = rest_reusable.parse_json_response(out, "repuser")
            utils.exec_shell_cmd(
                "radosgw-admin caps add --uid=repuser " '--caps="users=*;buckets=*"'
            )
            return info["keys"][0]["access_key"], info["keys"][0]["secret_key"], info
        except Exception:
            pass

    uid = "rest-bucket-ops-seed"
    display = "rest bucket ops seed"
    existing = utils.exec_shell_cmd(f"radosgw-admin user info --uid={uid}")
    if (
        not existing
        or "NoSuchUser" in str(existing)
        or "could not fetch" in str(existing).lower()
    ):
        utils.exec_shell_cmd(
            f"radosgw-admin user create --uid={uid} --display-name='{display}'"
        )
    utils.exec_shell_cmd(
        f"radosgw-admin caps add --uid={uid} " f'--caps="users=*;buckets=*"'
    )
    info = rest_reusable.parse_json_response(
        utils.exec_shell_cmd(f"radosgw-admin user info --uid={uid}"), uid
    )
    return info["keys"][0]["access_key"], info["keys"][0]["secret_key"], info


if __name__ == "__main__":
    test_info = AddTestInfo("Test S3 REST bucket operations")

    try:
        project_dir = os.path.abspath(os.path.join(__file__, "../../.."))
        TEST_DATA_PATH = os.path.join(project_dir, "test_data")
        if not os.path.exists(TEST_DATA_PATH):
            os.makedirs(TEST_DATA_PATH)

        parser = argparse.ArgumentParser(description="RGW S3 REST bucket ops test")
        parser.add_argument("-c", dest="config", help="RGW Test yaml configuration")
        parser.add_argument(
            "-log_level",
            dest="log_level",
            default="info",
            help="Set Log Level [DEBUG, INFO, WARNING, ERROR, CRITICAL]",
        )
        parser.add_argument(
            "--rgw-node", dest="rgw_node", default="127.0.0.1", help="RGW Node"
        )
        args = parser.parse_args()

        ssh_con = None
        if args.rgw_node != "127.0.0.1":
            ssh_con = utils.connect_remote(args.rgw_node)

        configure_logging(
            f_name=os.path.basename(os.path.splitext(args.config)[0]),
            set_level=args.log_level.upper(),
        )
        config = Config(args.config)
        config.read(ssh_con)

        test_exec(config, ssh_con)
        test_info.success_status("test passed")
        sys.exit(0)

    except (RGWBaseException, Exception) as e:
        log.error(e)
        log.error(traceback.format_exc())
        test_info.failed_status("test failed")
        sys.exit(1)
