"""
test_anonymous_user_cache.py - Public bucket listing as an anonymous user.

Polarion ID: CEPH-83573607

An unauthenticated GET of a public-read bucket must list the objects, and the
RGW log must show that the anonymous user was accessed.

Usage: test_anonymous_user_cache.py -c configs/test_anonymous_user_cache.yaml
"""

import argparse
import logging
import os
import socket
import ssl
import sys
import time
import traceback
import urllib.error
import urllib.request

sys.path.append(os.path.abspath(os.path.join(__file__, "../../../..")))

import v2.lib.resource_op as s3lib
import v2.utils.utils as utils
from v2.lib.exceptions import RGWBaseException, TestExecError
from v2.lib.resource_op import Config
from v2.lib.rgw_config_opts import CephConfOp
from v2.lib.s3.auth import Auth
from v2.tests.s3_swift import reusable
from v2.utils.log import configure_logging
from v2.utils.test_desc import AddTestInfo

log = logging.getLogger()


def _run(cmd, ssh_con):
    if ssh_con is not None:
        return utils.remote_exec_shell_cmd(ssh_con, cmd, return_output=True)
    return utils.exec_shell_cmd(cmd)


def _rgw_endpoint(config, ssh_con):
    port = utils.get_radosgw_port_no(ssh_con)
    if ssh_con is not None:
        ip = _run("hostname -I", ssh_con).split()[0]
    else:
        ip = socket.gethostbyname(socket.gethostname())
    scheme = "https" if config.ssl else "http"
    return scheme, ip, port


def test_exec(config, ssh_con):
    ceph_conf = CephConfOp(ssh_con)
    rgw_service = utils.RGWService()
    debug_set = False
    try:
        user_info = s3lib.create_users(config.user_count)[0]
        auth = Auth(user_info, ssh_con, ssl=config.ssl)
        rgw_conn = auth.do_auth()
        bucket_name = utils.gen_bucket_name_from_userid(user_info["user_id"], rand_no=0)
        bucket = reusable.create_bucket(bucket_name, rgw_conn, user_info)
        object_names = []
        for index in range(config.objects_count):
            key = f"anon-obj-{index}"
            bucket.put_object(Key=key, Body=f"anonymous-read-{index}")
            object_names.append(key)
        log.info("setting public-read ACL on %s", bucket_name)
        rgw_conn.meta.client.put_bucket_acl(Bucket=bucket_name, ACL="public-read")

        log.info("enabling RGW and messenger debug, then restarting RGW")
        ceph_conf.set_to_ceph_conf("global", "debug_rgw", "20", ssh_con)
        ceph_conf.set_to_ceph_conf("global", "debug_ms", "1", ssh_con)
        debug_set = True
        if rgw_service.restart(ssh_con) is False:
            raise TestExecError("RGW service restart failed")
        time.sleep(20)

        scheme, ip, port = _rgw_endpoint(config, ssh_con)
        url = f"{scheme}://{ip}:{port}/{bucket_name}/"
        log.info("anonymous GET %s", url)
        request = urllib.request.Request(url)
        context = ssl._create_unverified_context() if config.ssl else None
        try:
            with urllib.request.urlopen(request, timeout=60, context=context) as response:
                body = response.read().decode("utf-8", errors="ignore")
                status = response.status
        except urllib.error.HTTPError as http_error:
            raise TestExecError(
                f"anonymous list returned {http_error.code}"
            ) from http_error
        if status != 200:
            raise TestExecError(f"anonymous list returned {status}")
        missing = [name for name in object_names if name not in body]
        if missing:
            raise TestExecError(f"anonymous list is missing objects: {missing}")

        time.sleep(5)
        log_cmd = (
            "sudo journalctl --since '5 min ago' | grep -F 'uid+anonymous' || true"
        )
        log_out = _run(log_cmd, ssh_con) or ""
        if "uid+anonymous" not in log_out:
            raise TestExecError(
                "RGW log has no uid+anonymous entry after the anonymous list"
            )
        log.info("anonymous list succeeded and uid+anonymous is in the RGW log")
    finally:
        if debug_set:
            log.info("restoring RGW debug levels")
            ceph_conf.set_to_ceph_conf("global", "debug_rgw", "1/5", ssh_con)
            ceph_conf.set_to_ceph_conf("global", "debug_ms", "1/5", ssh_con)
            rgw_service.restart(ssh_con)


if __name__ == "__main__":
    test_info = AddTestInfo("RGW anonymous user cache access")
    try:
        parser = argparse.ArgumentParser(description="RGW anonymous user cache access")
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
        config = Config(args.config)
        config.read(ssh_con)
        test_info.started_info()
        test_exec(config, ssh_con)
        test_info.success_status("test passed")
        sys.exit(0)
    except (RGWBaseException, Exception) as error:
        log.error(error)
        log.error(traceback.format_exc())
        test_info.failed_status("test failed")
        sys.exit(1)
