"""
test_nfs_import_to_rgw.py - Copy files onto an RGW NFS mount and read them back with S3.

Polarion ID: CEPH-10914

The NFS cluster and /mnt/nfs1 mount must already exist. This test writes files
into a bucket directory on that mount, then checks the same bytes from S3.

Usage: test_nfs_import_to_rgw.py -c config/test_nfs_import_to_rgw.yaml
"""

import hashlib
import json
import logging
import os
import sys
import traceback

sys.path.append(os.path.abspath(os.path.join(__file__, "../../../..")))

import boto3
import v2.utils.utils as utils
from v2.lib.exceptions import RGWBaseException, TestExecError
from v2.lib.resource_op import Config
from v2.utils.log import configure_logging
from v2.utils.test_desc import AddTestInfo

log = logging.getLogger()


def _bucket_on_mount(mount_path):
    if not os.path.ismount(mount_path):
        raise TestExecError(f"{mount_path} is not mounted")
    listed = utils.exec_shell_cmd("radosgw-admin bucket list")
    if not listed:
        raise TestExecError("radosgw-admin bucket list failed")
    buckets = json.loads(listed)
    present = set(os.listdir(mount_path))
    matches = [name for name in buckets if name in present]
    if not matches:
        raise TestExecError(
            f"no RGW bucket directory is visible under {mount_path}"
        )
    return matches[0]


def _owner_keys(bucket_name):
    stats_raw = utils.exec_shell_cmd(
        f"radosgw-admin bucket stats --bucket {bucket_name}"
    )
    if not stats_raw:
        raise TestExecError(f"bucket stats failed for {bucket_name}")
    owner = json.loads(stats_raw)["owner"]
    info_raw = utils.exec_shell_cmd(f"radosgw-admin user info --uid {owner}")
    if not info_raw:
        raise TestExecError(f"user info failed for {owner}")
    key = json.loads(info_raw)["keys"][0]
    return key["access_key"], key["secret_key"]


def test_exec(config, ssh_con):
    mount_path = config.test_ops.get("mount_path", "/mnt/nfs1")
    bucket_name = _bucket_on_mount(mount_path)
    bucket_dir = os.path.join(mount_path, bucket_name)
    access_key, secret_key = _owner_keys(bucket_name)
    port = utils.get_radosgw_port_no(ssh_con)
    if ssh_con is not None:
        ip = utils.remote_exec_shell_cmd(
            ssh_con, "hostname -I", return_output=True
        ).split()[0]
    else:
        import socket

        ip = socket.gethostbyname(socket.gethostname())
    scheme = "https" if config.ssl else "http"
    endpoint = f"{scheme}://{ip}:{port}"
    s3 = boto3.client(
        "s3",
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        endpoint_url=endpoint,
        verify=False,
    )

    written = {}
    for index in range(config.objects_count):
        key = f"imported-{index}.txt"
        payload = f"nfs-import-{bucket_name}-{index}\n".encode()
        path = os.path.join(bucket_dir, key)
        log.info("writing %s on the NFS mount", path)
        encoded = payload.decode()
        result = utils.exec_shell_cmd(f"printf '%s' '{encoded}' | sudo tee {path}")
        if result is False:
            raise TestExecError(f"failed to write {path}")
        written[key] = hashlib.md5(payload).hexdigest()

    listed = s3.list_objects_v2(Bucket=bucket_name).get("Contents", [])
    names = {item["Key"] for item in listed}
    missing = [key for key in written if key not in names]
    if missing:
        raise TestExecError(f"S3 list is missing imported objects: {missing}")
    for key, digest in written.items():
        body = s3.get_object(Bucket=bucket_name, Key=key)["Body"].read()
        if hashlib.md5(body).hexdigest() != digest:
            raise TestExecError(f"md5 mismatch for imported object {key}")
    log.info("imported %s files from %s into bucket %s", len(written), mount_path, bucket_name)


if __name__ == "__main__":
    import argparse

    test_info = AddTestInfo("import files from NFS into RGW")
    try:
        parser = argparse.ArgumentParser(description="Import NFS files into RGW")
        parser.add_argument("-c", dest="config", help="RGW Test yaml configuration")
        parser.add_argument(
            "-log_level",
            dest="log_level",
            help="Set Log Level [DEBUG, INFO, WARNING, ERROR, CRITICAL]",
            default="info",
        )
        parser.add_argument(
            "--rgw-node", dest="rgw_node", help="RGW Node", default="127.0.0.1"
        )
        args = parser.parse_args()
        ssh_con = None
        if args.rgw_node != "127.0.0.1":
            ssh_con = utils.connect_remote(args.rgw_node)
        configure_logging(
            f_name=os.path.basename(os.path.splitext(args.config)[0]),
            set_level=args.log_level.upper(),
        )
        test_config = Config(args.config)
        test_config.read(ssh_con)
        test_info.started_info()
        test_exec(test_config, ssh_con)
        test_info.success_status("test passed")
        sys.exit(0)
    except (RGWBaseException, Exception) as error:
        log.error(error)
        log.error(traceback.format_exc())
        test_info.failed_status("test failed")
        sys.exit(1)
