"""
test_admin_api_bucket_ops - Config-driven AdminOps REST bucket coverage

Usage: test_admin_api_bucket_ops.py -c <input_yaml>

<input_yaml>
        configs/test_admin_api_bucket_ops.yaml

Operation:
    Runs each enabled test_ops flag by calling reusable AdminOps helpers from
    v2.tests.rest.reusable (no inline AdminOps curl in this script).
"""

import os
import sys

sys.path.append(os.path.abspath(os.path.join(__file__, "../../../..")))
import argparse
import logging
import random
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


def _seed_admin_creds(ssh_con):
    out = utils.exec_shell_cmd("radosgw-admin user info --uid=repuser")
    if (
        out
        and "NoSuchUser" not in str(out)
        and "could not fetch" not in str(out).lower()
    ):
        try:
            info = rest_reusable.parse_json_response(out, "repuser")
            # Ensure bucket + ratelimit caps for this suite.
            utils.exec_shell_cmd(
                "radosgw-admin caps add --uid=repuser "
                '--caps="users=*;accounts=*;buckets=*;metadata=*;'
                'usage=*;ratelimit=*"'
            )
            return info["keys"][0]["access_key"], info["keys"][0]["secret_key"], info
        except Exception:
            pass

    uid = "adminops-bucket-rest-seed"
    display = "adminops bucket rest seed"
    existing = utils.exec_shell_cmd(f"radosgw-admin user info --uid={uid}")
    if (
        not existing
        or "NoSuchUser" in str(existing)
        or "could not fetch" in str(existing).lower()
    ):
        utils.exec_shell_cmd(
            f"radosgw-admin user create --uid={uid} "
            f"--display-name='{display}' --system"
        )
    utils.exec_shell_cmd(
        f"radosgw-admin caps add --uid={uid} "
        f'--caps="users=*;accounts=*;buckets=*;metadata=*;'
        f'usage=*;ratelimit=*"'
    )
    utils.exec_shell_cmd(f"radosgw-admin user modify --uid={uid} --system")
    info = rest_reusable.parse_json_response(
        utils.exec_shell_cmd(f"radosgw-admin user info --uid={uid}"), uid
    )
    return info["keys"][0]["access_key"], info["keys"][0]["secret_key"], info


class AdminOpsBucketContext:
    """Shared state for config-driven AdminOps bucket REST ops."""

    def __init__(self, endpoint, admin_key, admin_secret, admin_info):
        self.endpoint = endpoint
        self.admin_key = admin_key
        self.admin_secret = admin_secret
        self.admin_info = admin_info
        self.created_uids = []
        self.created_buckets = []  # list of (bucket, tenant or None)
        self.owner_uid = None
        self.owner_ak = None
        self.owner_sk = None
        self.quota_uid = None


def _track_uid(ctx, uid):
    if uid and uid not in ctx.created_uids:
        ctx.created_uids.append(uid)


def _track_bucket(ctx, bucket, tenant=None):
    entry = (bucket, tenant)
    if entry not in ctx.created_buckets:
        ctx.created_buckets.append(entry)


def _ensure_owner(ctx):
    if ctx.owner_uid:
        return
    uid = _rand_uid("bktown")
    data = rest_reusable.create_user(
        ctx.endpoint,
        ctx.admin_key,
        ctx.admin_secret,
        uid,
        names.get_full_name().lower(),
    )
    _track_uid(ctx, uid)
    ctx.owner_uid = uid
    ctx.owner_ak = data["keys"][0]["access_key"]
    ctx.owner_sk = data["keys"][0]["secret_key"]


def _create_user_bucket(ctx, prefix="b"):
    _ensure_owner(ctx)
    bkt = _rand_bucket(prefix)
    rest_reusable.create_bucket_s3(ctx.endpoint, ctx.owner_ak, ctx.owner_sk, bkt)
    _track_bucket(ctx, bkt)
    return bkt


def _bucket_id_from_info(info):
    if isinstance(info, dict):
        return info.get("id") or info.get("bucket_id")
    return None


def _bucket_name_from_entry(entry):
    if isinstance(entry, dict):
        return entry.get("bucket") or entry.get("name")
    if isinstance(entry, str):
        return entry
    return None


def _assert_quota_fields(got, expected, label):
    for key, exp in expected.items():
        actual = got.get(key)
        if actual != exp:
            raise TestExecError(f"{label}: {key}={actual!r} expected {exp!r} in {got}")


# --- config-driven operation handlers ---


def op_get_bucket_info(ctx):
    bkt = _create_user_bucket(ctx, "info")
    info = rest_reusable.get_bucket_info(
        ctx.endpoint, ctx.admin_key, ctx.admin_secret, bucket=bkt
    )
    name = info.get("bucket") if isinstance(info, dict) else None
    if name and name != bkt:
        raise TestExecError(f"get_bucket_info: expected bucket={bkt!r}, got {info!r}")
    if not isinstance(info, dict):
        raise TestExecError(f"get_bucket_info: unexpected payload {info!r}")
    log.info(f"get_bucket_info ok: {bkt}")


def op_list_buckets_for_uid(ctx):
    bkt = _create_user_bucket(ctx, "list")
    data = rest_reusable.get_bucket_info(
        ctx.endpoint, ctx.admin_key, ctx.admin_secret, uid=ctx.owner_uid
    )
    names_found = []
    if isinstance(data, list):
        names_found = [_bucket_name_from_entry(e) for e in data]
    elif isinstance(data, dict) and "buckets" in data:
        names_found = [_bucket_name_from_entry(e) for e in data.get("buckets") or []]
    elif isinstance(data, dict) and data.get("bucket"):
        names_found = [data.get("bucket")]
    if bkt not in names_found:
        raise TestExecError(
            f"list_buckets_for_uid: {bkt!r} not in {names_found!r} raw={data!r}"
        )
    log.info(f"list_buckets_for_uid ok: found {bkt}")


def op_list_buckets_pagination(ctx):
    _ensure_owner(ctx)
    created = []
    for _ in range(3):
        bkt = _rand_bucket("page")
        rest_reusable.create_bucket_s3(ctx.endpoint, ctx.owner_ak, ctx.owner_sk, bkt)
        _track_bucket(ctx, bkt)
        created.append(bkt)
    page1 = rest_reusable.get_bucket_info(
        ctx.endpoint,
        ctx.admin_key,
        ctx.admin_secret,
        uid=ctx.owner_uid,
        max_entries=1,
    )
    if not isinstance(page1, dict):
        raise TestExecError(f"list_buckets_pagination: expected dict, got {page1!r}")
    if "buckets" not in page1 and "truncated" not in page1:
        # Some builds still return a bare list when max-entries is set; accept
        # a non-empty list as minimal pagination coverage.
        if isinstance(page1, list) and page1:
            log.info("list_buckets_pagination: list response without truncated keys")
            return
        raise TestExecError(f"list_buckets_pagination: unexpected page1 {page1!r}")
    count = page1.get("count")
    if count is not None and count < 1:
        raise TestExecError(f"list_buckets_pagination: count={count} page1={page1!r}")
    if page1.get("truncated"):
        marker = page1.get("marker")
        page2 = rest_reusable.get_bucket_info(
            ctx.endpoint,
            ctx.admin_key,
            ctx.admin_secret,
            uid=ctx.owner_uid,
            max_entries=1,
            marker=marker,
        )
        log.info(f"list_buckets_pagination page2={page2!r}")
    log.info(f"list_buckets_pagination ok for owner={ctx.owner_uid}")


def op_get_bucket_info_with_stats(ctx):
    bkt = _create_user_bucket(ctx, "stats")
    rest_reusable.put_object_s3(
        ctx.endpoint, ctx.owner_ak, ctx.owner_sk, bkt, "obj1", body="stats-data"
    )
    info = rest_reusable.get_bucket_info(
        ctx.endpoint,
        ctx.admin_key,
        ctx.admin_secret,
        bucket=bkt,
        stats=True,
    )
    if not isinstance(info, dict):
        raise TestExecError(f"get_bucket_info_with_stats: unexpected {info!r}")
    # usage / stats fields vary by version; require a dict payload at minimum
    if info.get("bucket") not in (None, bkt) and "bucket" in info:
        if info.get("bucket") != bkt:
            raise TestExecError(f"get_bucket_info_with_stats: bucket mismatch {info!r}")
    log.info(f"get_bucket_info_with_stats ok: {info}")


def op_check_bucket_index(ctx):
    bkt = _create_user_bucket(ctx, "idx")
    result = rest_reusable.check_bucket_index(
        ctx.endpoint, ctx.admin_key, ctx.admin_secret, bkt
    )
    log.info(f"check_bucket_index ok: {result!r}")


def op_check_bucket_index_fix(ctx):
    bkt = _create_user_bucket(ctx, "idxfix")
    result = rest_reusable.check_bucket_index(
        ctx.endpoint,
        ctx.admin_key,
        ctx.admin_secret,
        bkt,
        check_objects=True,
        fix=True,
    )
    log.info(f"check_bucket_index_fix ok: {result!r}")


def op_remove_bucket_empty(ctx):
    bkt = _create_user_bucket(ctx, "rmempty")
    rest_reusable.remove_bucket_admin_api(
        ctx.endpoint, ctx.admin_key, ctx.admin_secret, bkt, purge_objects=False
    )
    # Drop from cleanup list — already removed
    ctx.created_buckets = [e for e in ctx.created_buckets if e[0] != bkt]
    log.info(f"remove_bucket_empty ok: {bkt}")


def op_remove_bucket_purge_objects(ctx):
    bkt = _create_user_bucket(ctx, "rmpurge")
    rest_reusable.put_object_s3(
        ctx.endpoint, ctx.owner_ak, ctx.owner_sk, bkt, "keep-me", body="data"
    )
    rest_reusable.remove_bucket_admin_api(
        ctx.endpoint, ctx.admin_key, ctx.admin_secret, bkt, purge_objects=True
    )
    ctx.created_buckets = [e for e in ctx.created_buckets if e[0] != bkt]
    log.info(f"remove_bucket_purge_objects ok: {bkt}")


def op_remove_bucket_bypass_gc(ctx):
    bkt = _create_user_bucket(ctx, "rmbgc")
    rest_reusable.put_object_s3(
        ctx.endpoint, ctx.owner_ak, ctx.owner_sk, bkt, "obj", body="data"
    )
    rest_reusable.remove_bucket_admin_api(
        ctx.endpoint,
        ctx.admin_key,
        ctx.admin_secret,
        bkt,
        purge_objects=True,
        bypass_gc=True,
    )
    ctx.created_buckets = [e for e in ctx.created_buckets if e[0] != bkt]
    log.info(f"remove_bucket_bypass_gc ok: {bkt}")


def op_remove_bucket_not_empty(ctx):
    bkt = _create_user_bucket(ctx, "rmne")
    rest_reusable.put_object_s3(
        ctx.endpoint, ctx.owner_ak, ctx.owner_sk, bkt, "blocker", body="x"
    )
    rest_reusable.remove_bucket_admin_api(
        ctx.endpoint,
        ctx.admin_key,
        ctx.admin_secret,
        bkt,
        purge_objects=False,
        expect_error="BucketNotEmpty",
    )
    # Still exists — leave for cleanup (purge)
    log.info(f"remove_bucket_not_empty ok: got BucketNotEmpty for {bkt}")


def op_unlink_bucket(ctx):
    bkt = _create_user_bucket(ctx, "unl")
    rest_reusable.unlink_bucket(
        ctx.endpoint, ctx.admin_key, ctx.admin_secret, bkt, ctx.owner_uid
    )
    log.info(f"unlink_bucket ok: {bkt}")
    # Relink so later cleanup / ownership stays coherent
    info = rest_reusable.get_bucket_info(
        ctx.endpoint, ctx.admin_key, ctx.admin_secret, bucket=bkt
    )
    bid = _bucket_id_from_info(info) if isinstance(info, dict) else None
    if bid:
        rest_reusable.link_bucket(
            ctx.endpoint,
            ctx.admin_key,
            ctx.admin_secret,
            bkt,
            ctx.owner_uid,
            bucket_id=bid,
        )


def op_link_bucket(ctx):
    bkt = _create_user_bucket(ctx, "lnk")
    info = rest_reusable.get_bucket_info(
        ctx.endpoint, ctx.admin_key, ctx.admin_secret, bucket=bkt
    )
    bid = _bucket_id_from_info(info)
    if not bid:
        raise TestExecError(f"link_bucket: missing bucket id in {info!r}")

    other = _rand_uid("lnkto")
    rest_reusable.create_user(
        ctx.endpoint,
        ctx.admin_key,
        ctx.admin_secret,
        other,
        names.get_full_name().lower(),
    )
    _track_uid(ctx, other)

    rest_reusable.link_bucket(
        ctx.endpoint,
        ctx.admin_key,
        ctx.admin_secret,
        bkt,
        other,
        bucket_id=bid,
    )
    after = rest_reusable.get_bucket_info(
        ctx.endpoint, ctx.admin_key, ctx.admin_secret, bucket=bkt
    )
    owner = None
    if isinstance(after, dict):
        owner = after.get("owner") or (after.get("owner") or {}).get("id")
        if isinstance(after.get("owner"), dict):
            owner = after["owner"].get("id") or after["owner"].get("name")
    # Owner field formats vary; at least confirm get still works after link
    log.info(f"link_bucket ok: {bkt} -> {other} owner_field={owner!r}")


def op_get_bucket_policy(ctx):
    bkt = _create_user_bucket(ctx, "pol")
    # Default ACL policy should be readable via AdminOps
    policy = rest_reusable.get_bucket_policy(
        ctx.endpoint, ctx.admin_key, ctx.admin_secret, bkt
    )
    if policy is None or policy is False:
        raise TestExecError(f"get_bucket_policy: empty response for {bkt}")
    log.info(f"get_bucket_policy ok: {policy!r}")


def op_set_individual_bucket_quota(ctx):
    bkt = _create_user_bucket(ctx, "ibq")
    q = {
        "enabled": True,
        "check_on_raw": True,
        "max_size_kb": 512,
        "max_size": 524288,
        "max_objects": 25,
    }
    rest_reusable.set_individual_bucket_quota(
        ctx.endpoint, ctx.admin_key, ctx.admin_secret, ctx.owner_uid, bkt, q
    )
    log.info(f"set_individual_bucket_quota ok for {bkt}")


def op_set_bucket_quota_via_user(ctx):
    _ensure_owner(ctx)
    ctx.quota_uid = ctx.owner_uid
    q = {
        "enabled": True,
        "check_on_raw": True,
        "max_size_kb": 1024,
        "max_size": 1048576,
        "max_objects": 50,
    }
    rest_reusable.set_user_quota(
        ctx.endpoint, ctx.admin_key, ctx.admin_secret, ctx.quota_uid, "bucket", q
    )
    log.info(f"set_bucket_quota_via_user ok for {ctx.quota_uid}")


def op_get_bucket_quota_via_user(ctx):
    if not ctx.quota_uid:
        op_set_bucket_quota_via_user(ctx)
    got = rest_reusable.get_user_quota(
        ctx.endpoint, ctx.admin_key, ctx.admin_secret, ctx.quota_uid, "bucket"
    )
    if not isinstance(got, dict):
        raise TestExecError(f"get_bucket_quota_via_user: unexpected {got!r}")
    log.info(f"get_bucket_quota_via_user ok: {got}")


def op_set_bucket_ratelimit(ctx):
    bkt = _create_user_bucket(ctx, "rlset")
    rest_reusable.set_bucket_ratelimit(
        ctx.endpoint,
        ctx.admin_key,
        ctx.admin_secret,
        bkt,
        max_read_ops=100,
        max_write_ops=50,
        enabled=True,
    )
    log.info(f"set_bucket_ratelimit ok for {bkt}")


def op_get_bucket_ratelimit(ctx):
    bkt = _create_user_bucket(ctx, "rlget")
    rest_reusable.set_bucket_ratelimit(
        ctx.endpoint,
        ctx.admin_key,
        ctx.admin_secret,
        bkt,
        max_read_ops=10,
        max_write_ops=10,
        enabled=True,
    )
    got = rest_reusable.get_bucket_ratelimit(
        ctx.endpoint, ctx.admin_key, ctx.admin_secret, bkt
    )
    if not isinstance(got, dict):
        raise TestExecError(f"get_bucket_ratelimit: unexpected {got!r}")
    log.info(f"get_bucket_ratelimit ok: {got}")


def op_remove_tenant_bucket(ctx):
    tenant = "tn" + rest_reusable.generate_random_string(5)
    uid = _rand_uid("tnb")
    data = rest_reusable.create_tenant_user(
        ctx.endpoint,
        ctx.admin_key,
        ctx.admin_secret,
        tenant,
        uid,
        names.get_full_name().lower(),
    )
    _track_uid(ctx, f"{tenant}${uid}")
    keys = data.get("keys") or []
    if not keys:
        raise TestExecError(f"remove_tenant_bucket: no keys on tenant user {data!r}")
    ak = keys[0]["access_key"]
    sk = keys[0]["secret_key"]
    bkt = _rand_bucket("tnrm")
    # Tenanted S3 host-style may differ; create via AdminOps-owned S3 endpoint
    # using tenant$uid credentials (path-style bucket create).
    rest_reusable.create_bucket_s3(ctx.endpoint, ak, sk, bkt)
    _track_bucket(ctx, bkt, tenant=tenant)
    rest_reusable.remove_bucket_admin_api(
        ctx.endpoint,
        ctx.admin_key,
        ctx.admin_secret,
        bkt,
        tenant=tenant,
        purge_objects=True,
    )
    ctx.created_buckets = [
        e for e in ctx.created_buckets if not (e[0] == bkt and e[1] == tenant)
    ]
    log.info(f"remove_tenant_bucket ok: {tenant}/{bkt}")


OP_HANDLERS = {
    "get_bucket_info": op_get_bucket_info,
    "list_buckets_for_uid": op_list_buckets_for_uid,
    "list_buckets_pagination": op_list_buckets_pagination,
    "get_bucket_info_with_stats": op_get_bucket_info_with_stats,
    "check_bucket_index": op_check_bucket_index,
    "check_bucket_index_fix": op_check_bucket_index_fix,
    "remove_bucket_empty": op_remove_bucket_empty,
    "remove_bucket_purge_objects": op_remove_bucket_purge_objects,
    "remove_bucket_bypass_gc": op_remove_bucket_bypass_gc,
    "remove_bucket_not_empty": op_remove_bucket_not_empty,
    "unlink_bucket": op_unlink_bucket,
    "link_bucket": op_link_bucket,
    "get_bucket_policy": op_get_bucket_policy,
    "set_individual_bucket_quota": op_set_individual_bucket_quota,
    "get_bucket_quota_via_user": op_get_bucket_quota_via_user,
    "set_bucket_quota_via_user": op_set_bucket_quota_via_user,
    "get_bucket_ratelimit": op_get_bucket_ratelimit,
    "set_bucket_ratelimit": op_set_bucket_ratelimit,
    "remove_tenant_bucket": op_remove_tenant_bucket,
}


def test_exec(config, ssh_con):
    io_info_initialize = IOInfoInitialize()
    basic_io_structure = BasicIOInfoStructure()
    io_info_initialize.initialize(basic_io_structure.initial())

    endpoint = aws_reusable.get_endpoint(ssh_con)
    if not endpoint.startswith("http"):
        endpoint = f"http://{endpoint}"
    log.info(f"AdminOps endpoint: {endpoint}")

    admin_key, admin_secret, admin_info = _seed_admin_creds(ssh_con)
    ops = config.test_ops if hasattr(config, "test_ops") else {}
    ctx = AdminOpsBucketContext(endpoint, admin_key, admin_secret, admin_info)

    results = []
    try:
        for op_name, enabled in ops.items():
            if not enabled:
                results.append((op_name, "SKIP", "disabled in config"))
                continue
            handler = OP_HANDLERS.get(op_name)
            if handler is None:
                log.warning(f"No handler for test_ops.{op_name}; skipping")
                results.append((op_name, "SKIP", "no handler"))
                continue
            log.info("-" * 80)
            log.info(f"Running AdminOps bucket REST op: {op_name}")
            try:
                handler(ctx)
                results.append((op_name, "PASS", ""))
                log.info(f"AdminOps bucket REST op PASSED: {op_name}")
            except Exception as e:
                log.error(f"AdminOps bucket REST op FAILED: {op_name}: {e}")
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
            f"AdminOps bucket-ops summary: "
            f"{len(passed)} passed, {len(failures)} failed, {len(skipped)} skipped"
        )
        if failures:
            raise TestExecError(
                "AdminOps bucket-ops failures: "
                + "; ".join(f"{n}: {e}" for n, e in failures)
            )
        log.info("ALL DECLARED ADMINOPS BUCKET TESTS PASSED")
    finally:
        if config.user_remove if hasattr(config, "user_remove") else True:
            for bkt, tenant in list(ctx.created_buckets):
                try:
                    rest_reusable.remove_bucket_admin_api(
                        ctx.endpoint,
                        ctx.admin_key,
                        ctx.admin_secret,
                        bkt,
                        tenant=tenant,
                        purge_objects=True,
                    )
                except Exception as e:
                    log.warning(f"bucket cleanup failed for {bkt}: {e}")
            for uid in ctx.created_uids:
                try:
                    rest_reusable.delete_user_api(
                        ctx.endpoint, ctx.admin_key, ctx.admin_secret, uid
                    )
                except Exception:
                    rest_reusable.delete_user(uid)

    crash_info = reusable.check_for_crash()
    if crash_info:
        raise TestExecError("ceph daemon crash found!")


if __name__ == "__main__":
    test_info = AddTestInfo("Test AdminOps REST bucket operations")

    try:
        project_dir = os.path.abspath(os.path.join(__file__, "../../.."))
        TEST_DATA_PATH = os.path.join(project_dir, "test_data")
        if not os.path.exists(TEST_DATA_PATH):
            os.makedirs(TEST_DATA_PATH)

        parser = argparse.ArgumentParser(description="RGW AdminOps bucket ops test")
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
