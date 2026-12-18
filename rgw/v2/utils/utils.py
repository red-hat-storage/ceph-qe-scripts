import configparser
import datetime
import hashlib
import json
import logging
import os
import random
import shutil
import socket
import string
import subprocess
import time
from random import randint
from re import S
from urllib.parse import urlparse

import botocore
import paramiko
import yaml
from v2.lib.exceptions import SyncFailedError, TestExecError

BUCKET_NAME_PREFIX = "bucky" + "-" + str(random.randrange(1, 5000))
S3_OBJECT_NAME_PREFIX = "key"
log = logging.getLogger()

_FIPS_ENABLED_PATH = "/proc/sys/crypto/fips_enabled"
_orig_hashlib_md5 = hashlib.md5


def is_fips_enabled():
    """Return True when the kernel is running in FIPS mode."""
    try:
        with open(_FIPS_ENABLED_PATH, "r") as fh:
            return fh.read().strip() == "1"
    except OSError:
        return False


_FIPS_ENABLED = is_fips_enabled()


def md5(*args, **kwargs):
    """MD5 for non-cryptographic checksums. FIPS requires usedforsecurity=False."""
    kwargs["usedforsecurity"] = False
    return _orig_hashlib_md5(*args, **kwargs)


class FipsAutoAddPolicy(paramiko.MissingHostKeyPolicy):
    """Auto-add unknown host keys without MD5 fingerprinting."""

    def missing_host_key(self, client, hostname, key):
        client.get_host_keys().add(hostname, key.get_name(), key)
        if getattr(client, "_host_keys_filename", None):
            client.save_host_keys(client._host_keys_filename)
        log.info(
            "Adding %s host key for %s (FIPS: skip MD5 fingerprint)",
            key.get_name(),
            hostname,
        )


# Only redirect MD5 on FIPS hosts. Non-FIPS keeps stock hashlib.md5 / paramiko.
if _FIPS_ENABLED:
    hashlib.md5 = md5
    if hasattr(paramiko, "pkey") and hasattr(paramiko.pkey, "md5"):
        paramiko.pkey.md5 = md5


def exec_long_running_shell_cmd(cmd):
    try:
        log.info("executing cmd: %s" % cmd)
        pr = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
            shell=True,
        )
        # Poll process.stdout to show stdout live
        while True:
            output = pr.stdout.readline()
            if output:
                log.info(output.strip())
            if pr.poll() is not None:
                break
        print()
        rc = pr.poll()
        if rc == 0:
            log.info("cmd executed")
            return True
        else:
            raise Exception("error occured \nreturncode: %s" % (rc))
    except Exception as e:
        log.error("cmd execution failed")
        log.error(e)
        get_crash_log()
        return False


def exec_shell_cmd(cmd, debug_info=False, return_err=False):
    try:
        log.info("executing cmd: %s" % cmd)
        pr = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=False,
            shell=True,
        )
        out, err = pr.communicate()
        out = out.decode("utf-8", errors="ignore")
        err = err.decode("utf-8", errors="ignore")
        if pr.returncode == 0:
            log.info("cmd executed")
            if out is not None:
                log.info(out)
                if debug_info == True:
                    log.info(err)
                    return out, err
                else:
                    return out
        else:
            if return_err == True:
                return err
            raise Exception(
                f"stderr: {err} \nreturncode: {pr.returncode} \nstdout:{out}"
            )
    except Exception as e:
        log.error("cmd execution failed")
        log.error(e)
        get_crash_log()
        return False


# cephadm bootstrap generates this key for cephuser and authorizes it on every
# node. Suites run under sudo, so ~/.ssh would be /root/.ssh and miss the key.
CEPHUSER_SSH_KEY = "/home/cephuser/.ssh/id_rsa"


def connect_remote(rgw_host, user_nm="cephuser", key_filename=None):
    """Open a key-based SSH session to a cluster node.

    Password authentication is not supported. The default key is the cephuser
    keypair written by cephadm bootstrap.
    """
    key_path = key_filename or CEPHUSER_SSH_KEY
    if not os.path.isfile(key_path):
        raise Exception(
            f"SSH private key not found at {key_path}. "
            "Password authentication is not supported."
        )
    log.info("SSH connect to %s as %s with key %s", rgw_host, user_nm, key_path)
    ssh = paramiko.SSHClient()
    if _FIPS_ENABLED:
        ssh.set_missing_host_key_policy(FipsAutoAddPolicy())
    else:
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(
        rgw_host,
        port=22,
        username=user_nm,
        key_filename=key_path,
        look_for_keys=False,
        allow_agent=False,
        timeout=3,
    )
    if ssh is None:
        raise Exception("Connection with remote machine failed")
    return ssh


def remote_exec_shell_cmd(ssh, cmd, return_output=False):
    try:
        log.info("executing cmd on remote node: %s" % cmd)
        stdin, stdout, stderr = ssh.exec_command(cmd)
        cmd_output = stdout.read().decode()
        cmd_error = stderr.read().decode()
        # Prefer the remote exit status. Ceph commands often print non-fatal
        # warnings on stderr (e.g. crimson experimental-feature notices) even
        # when the operation succeeds (return code 0).
        exit_status = stdout.channel.recv_exit_status()
        log.info(cmd_output)
        if cmd_error:
            if exit_status == 0:
                log.warning(cmd_error)
            else:
                log.error(cmd_error)
        if exit_status == 0:
            if return_output:
                return cmd_output
            return True
        return False
    except Exception as e:
        log.error("cmd execution failed on remote machine")
        log.error(e)
        get_crash_log()
        return False


def get_crash_log():
    # dump the crash log information on to the console, if any
    _, ceph_version_name = get_ceph_version()
    if ceph_version_name in ["luminous", "nautilus"]:
        crash_path = "sudo ls -t /var/lib/ceph/crash/*/log | head -1"
    else:
        crash_path = "sudo ls -t /var/lib/ceph/*/crash/*/log | head -1"
    out = exec_shell_cmd(crash_path)
    crash_file = out.rstrip("\n")
    if os.path.isfile(crash_file):
        cmd = f"cat {crash_file}"
        exec_shell_cmd(cmd)


def get_md5(fname):
    log.info("fname: %s" % fname)
    return hashlib.md5(open(fname, "rb").read()).hexdigest()
    # return "@424242"


def get_file_size(min, max):
    size = lambda x: x if x % 5 == 0 else size(randint(min, max))
    return size(randint(min, max))


def create_file(fname, size):
    # give the size in mega bytes.
    file_size = 1024 * 1024 * size
    with open(fname, "wb") as f:
        f.truncate(file_size)
    fname_with_path = os.path.abspath(fname)
    # md5 = get_md5(fname)
    return fname_with_path


def split_file(fname, size_to_split=5, splitlocation=""):
    # size_to_split should be in MBs
    split_cmd = (
        "split" + " " + "-b" + str(size_to_split) + "m " + fname + " " + splitlocation
    )
    exec_shell_cmd(split_cmd)


def cleanup_test_data_path(test_data_path):
    """
    Deletes all files and directories in mentioned test_data_path
    Args:
        test_data_path(str): Test data path
    """
    for filename in os.listdir(test_data_path):
        file_path = os.path.join(test_data_path, filename)
        try:
            if os.path.isfile(file_path) or os.path.islink(file_path):
                os.unlink(file_path)
            elif os.path.isdir(file_path):
                shutil.rmtree(file_path)
        except Exception as e:
            log.error("Failed to delete %s. Reason: %s" % (file_path, e))


class FileOps(object):
    def __init__(self, filename, type):
        self.type = type
        self.fname = filename

    def get_data(self):
        data = None
        with open(self.fname, "r") as fp:
            if self.type == "json":
                data = json.load(fp)
            if self.type == "txt" or self.type == "ceph.conf":
                raw_data = fp.readlines()
                tmp = lambda x: x.rstrip("\n")
                data = list(map(tmp, raw_data))
            if self.type == "yaml":
                data = yaml.safe_load(fp)
        fp.close()
        return data

    def add_data(self, data, ssh_con=None):
        with open(self.fname, "w") as fp:
            if self.type == "json":
                json.dump(data, fp, indent=4)
            if self.type == "txt":
                fp.write(data)
            if self.type == "ceph.conf":
                if ssh_con is not None:
                    destination = "/etc/ceph/ceph.conf"
                    data.write(fp)
                    fp.close()
                    sftp_client = ssh_con.open_sftp()
                    sftp_client.put(self.fname, destination)
                    sftp_client.close()
                else:
                    data.write(fp)
            elif self.type is None:
                data.write(fp)
            elif self.type == "yaml":
                yaml.dump(data, fp, default_flow_style=False)
        fp.close()


class ConfigParse(object):
    def __init__(self, fname, ssh_con=None, no_remote_read=False):
        self.fname = fname
        self.cfg = configparser.ConfigParser()
        if no_remote_read:
            # Empty parser; used when cluster config is applied via ceph config set only
            return
        if ssh_con is not None:
            tmp_file = fname + ".rgw.tmp"
            remote_path = fname
            sftp_client = ssh_con.open_sftp()
            try:
                sftp_client.get(remote_path, tmp_file)
            except Exception as e:
                # SFTP cannot stat/read (e.g. /etc/ceph/ceph.conf is root-only); use sudo
                log.info(
                    "SFTP get %s failed (%s); reading via sudo cat on remote",
                    remote_path,
                    e,
                )
                stdin, stdout, stderr = ssh_con.exec_command(
                    "sudo cat %s" % remote_path
                )
                exit_status = stdout.channel.recv_exit_status()
                out_b = stdout.read()
                err_b = stderr.read().decode()
                if exit_status != 0:
                    raise OSError(
                        "Could not read %s on remote (sudo cat failed): %s"
                        % (remote_path, err_b)
                    )
                with open(tmp_file, "wb") as fp:
                    fp.write(out_b)
            finally:
                sftp_client.close()
            self.cfg.read(tmp_file)
            self.fname = tmp_file
        else:
            self.cfg.read(fname)

    def set(self, section, option, value=None):
        self.cfg.set(section, option, value)
        return self.cfg

    def add_section(self, section):
        try:
            self.cfg.add_section(section)
            return self.cfg
        except configparser.DuplicateSectionError as e:
            log.info("section already exists: %s" % e)
            return self.cfg

    def check_if_section_exists(self, section):
        log.info("checking if section: {} exists".format(section))
        exists = self.cfg.has_section(section)
        log.info("section exists status: {}".format(exists))
        return exists


def make_copy_of_file(f1, f2):
    """
    copy f1 to f2 location
    """
    cmd = "sudo cp %s %s" % (f1, f2)
    executed_status = exec_shell_cmd(cmd)
    if not executed_status[0]:
        return executed_status
    else:
        return os.path.abspath(f2)


def get_cluster_fsid():
    cluster_fsid = exec_shell_cmd("sudo ceph config get mon fsid")
    return cluster_fsid.rstrip("\n")


class CephOrch:
    """
    class for constructing ceph orch command
    """

    def __init__(self):
        pass

    def cmd(self, options):
        """

        Args:
            options ([list]): list of options for the command

        Returns:
            str: fully constructed ceph orch command
        """
        options = " ".join(options)
        log.info(f"forming ceph orch command, options: {options}")
        cmd = f"sudo ceph orch {options}"
        return cmd


class SystemCTL:
    """
    class for constructing systemctl command
    """

    """
    TODO : The below logic should be further enhanced to support running
    multiple RGWs on the same node.
    """

    def __init__(self, unit="ceph-radosgw@rgw.`hostname -s`.rgw0.service"):
        _, self.ceph_version_name = get_ceph_version()
        if self.ceph_version_name == "luminous":
            self.unit = "ceph-radosgw.target"
        else:
            self.unit = unit

    def cmd(self, option):
        """

        Args:
            option (str): supports start | stop | restart

        Returns:
            str: fully constructed systemctl command
        """
        return f"sudo systemctl {option} {self.unit}"


class CephOrchRGWSrv:
    """
    class which constructs ceph orch rgw sevice
    """

    def __init__(self):
        self.ceph_orch = CephOrch()
        self.unit = self._unit

    @property
    def _unit(self):
        """
        get the service unit name
        """
        options = ["ls", "rgw", "-f", "json"]
        rgw_orch_ls_cmd = self.ceph_orch.cmd(options)
        rgw_orch_ls = exec_shell_cmd(rgw_orch_ls_cmd)
        rgw_service = json.loads(rgw_orch_ls)
        rgw_service_name = rgw_service[0]["service_name"]
        return rgw_service_name

    def cmd(self, option):
        """

        Args:
            option str: supports start | stop | restart

        Returns:
            str: fully constructed ceph orch service command
        """
        cmd = self.ceph_orch.cmd([option, self.unit])
        return cmd


def rgw_daemons_status(retry_attempts=10, retry_delay=15):
    for attempt in range(retry_attempts):
        try:
            # Step 1: Check RGW daemons via 'ceph orch ps'
            orch_ps_cmd = "ceph orch ps --daemon_type=rgw --format json"
            orch_ps_output = json.loads(exec_shell_cmd(orch_ps_cmd))
            running_daemons = sum(
                1 for daemon in orch_ps_output if daemon["status_desc"] == "running"
            )
            log.info(f"Running RGW daemons from ceph orch ps: {running_daemons}")

            # Step 2: Check RGW service details via 'ceph orch ls'
            orch_ls_cmd = "ceph orch ls --service_type=rgw --format json"
            orch_ls_raw = exec_shell_cmd(orch_ls_cmd)
            log.info(f"Raw ceph orch ls output: {orch_ls_raw}")
            orch_ls_output = json.loads(orch_ls_raw)

            if not orch_ls_output:
                log.warning("No RGW services found in ceph orch ls")
                raise TestExecError("No RGW services found")

            # Sum expected and running daemons across all RGW services
            expected_daemons = 0
            running_daemons_from_ls = 0
            for service in orch_ls_output:
                try:
                    service_size = service["status"]["size"]
                    service_running = service["status"]["running"]
                    expected_daemons += service_size
                    running_daemons_from_ls += service_running
                    log.info(
                        f"Service {service['service_name']}: size={service_size}, running={service_running}"
                    )
                except KeyError as e:
                    log.error(f"Missing key {e} in service: {service}")
                    raise TestExecError(f"Invalid orch ls output format: missing {e}")

            log.info(
                f"Total Expected RGW daemons: {expected_daemons}, Running: {running_daemons_from_ls}"
            )

            # Step 3: Check RGW daemons via 'ceph -s --format json' using jq
            ceph_s_json_cmd = (
                "ceph -s --format json | jq -r "
                "'.servicemap.services.rgw.daemons | to_entries | "
                'map(select(.key != "summary")) | .[] | .value.metadata.id\''
            )

            try:
                ceph_s_output = exec_shell_cmd(ceph_s_json_cmd)
            except Exception as e:
                log.error(f"Failed to execute ceph -s command: {str(e)}")
                raise TestExecError(f"ceph -s command failed: {str(e)}")

            if not ceph_s_output or ceph_s_output.isspace():
                log.warning("No RGW daemons found in ceph -s --format json output")
                raise TestExecError("No RGW daemons found in ceph -s")

            # Count unique RGW daemon IDs to avoid duplicates
            ceph_s_daemons_list = [
                line for line in ceph_s_output.strip().split("\n") if line.strip()
            ]
            ceph_s_daemons_unique = len(set(ceph_s_daemons_list))
            log.info(
                f"RGW daemons from ceph -s --format json (raw): {len(ceph_s_daemons_list)}"
            )
            log.info(
                f"RGW daemons from ceph -s --format json (unique): {ceph_s_daemons_unique}"
            )
            log.info(f"Daemon IDs: {ceph_s_daemons_list}")

            # Verify that the number of running daemons matches the expected count
            if (
                running_daemons == expected_daemons
                and running_daemons_from_ls == expected_daemons
                and ceph_s_daemons_unique == expected_daemons
            ):
                log.info("All RGW daemons are running and counts match across commands")
                return True
            else:
                log.warning(
                    f"Daemon count mismatch: orch_ps={running_daemons}, "
                    f"orch_ls={running_daemons_from_ls}, ceph_s={ceph_s_daemons_unique}, "
                    f"expected={expected_daemons}"
                )
                raise TestExecError("RGW daemon count mismatch")

        except (json.JSONDecodeError, TestExecError) as e:
            log.warning(f"Attempt {attempt + 1}/{retry_attempts} failed: {str(e)}")
            if attempt < retry_attempts - 1:
                log.info(f"Retrying after {retry_delay} seconds...")
                time.sleep(retry_delay)
            else:
                log.error(
                    "All retry attempts exhausted. RGW daemons are not fully running."
                )
                raise TestExecError("RGW daemons are not running after retries")

    return False


class RGWService:
    """
    Implements RGW service operation
    """

    def __init__(self):
        _, self.ceph_version_name = get_ceph_version()
        if self.ceph_version_name in ["luminous", "nautilus"]:
            log.info("using systemctl")
            self.srv = SystemCTL()
        else:
            log.info("using ceph orch")
            self.srv = CephOrchRGWSrv()

    def restart(self, ssh_con=None):
        """
        Restarts the RGW service and verifies daemon status post-restart.

        Args:
            ssh_con: SSH connection for remote execution.

        Returns:
            bool: True if restart and daemon status check succeed, False otherwise.
        """
        try:
            log.info("Restarting RGW service")
            cmd = self.srv.cmd("restart")
            if ssh_con is not None:
                log.info("Executing restart on remote node")
                if not remote_exec_shell_cmd(ssh_con, cmd):
                    log.error("Failed to restart RGW service on remote node")
                    return False
            else:
                log.info("Executing restart on local node")
                if not exec_shell_cmd(cmd):
                    log.error("Failed to restart RGW service on local node")
                    return False

            # Verify RGW daemon status after restart
            log.info("Verifying RGW daemon status after restart")
            if not rgw_daemons_status():
                log.error("RGW daemons not fully running after restart")
                return False

            log.info("RGW service restarted and daemons verified successfully")
            return True
        except Exception as e:
            log.error(f"Error during RGW restart or status check: {str(e)}")
            return False

    def stop(self, ssh_con=None):
        """
        stops the service
        """
        log.info("stopping service")
        cmd = self.srv.cmd("stop")
        if ssh_con is not None:
            return remote_exec_shell_cmd(ssh_con, cmd)
        else:
            return exec_shell_cmd(cmd)

    def start(self, ssh_con=None):
        """
        starts the service
        """
        log.info("starting service")
        cmd = self.srv.cmd("start")
        if ssh_con is not None:
            return remote_exec_shell_cmd(ssh_con, cmd)
        else:
            return exec_shell_cmd(cmd)

    def status(self, ssh_con=None):
        """
        Get status of the service
        """
        log.info("service status")
        cmd = self.srv.cmd("status")
        if ssh_con is not None:
            return remote_exec_shell_cmd(ssh_con, cmd)
        else:
            return exec_shell_cmd(cmd)


def get_rgw_frontends():
    """Retrieve RGW's frontend configuration."""
    try:
        out = exec_shell_cmd("sudo ceph config dump --format json")
        configs = json.loads(out)

        for config in configs:
            if config.get("name", "").lower() == "rgw_frontends":
                return config.get("value")
    except BaseException as be:
        log.debug(be)


def get_radosgw_port_no(ssh_con=None):
    """
    Return the RGW gateway port number.

    The port number is retrieved by
        - Using `ceph config dump`. (Supported from 5.0)
        - Using netstat
    """
    frontend_values = get_rgw_frontends()
    if frontend_values:
        configs = frontend_values.split()
        for config in configs:
            if "port" in config:
                return config.split("=")[-1]
    if ssh_con is not None:
        stdin, stdout, stderr = ssh_con.exec_command(
            "sudo netstat -nltp | grep radosgw"
        )
        op = stdout.readline().strip()
    else:
        op = exec_shell_cmd("sudo netstat -nltp | grep radosgw")
    log.info(f"output: {op}")

    if not op:
        raise Exception("Unable to determine the RADOSGW port.")

    x = op.split(" ")
    port = [i for i in x if ":" in i][0].split(":")[1]
    log.info(f"RADOSGW port is: {port}")

    return port


def is_rgw_secure():
    """Check if RGW endpoint is secure."""
    frontend_values = get_rgw_frontends()
    if frontend_values:
        configs = frontend_values.split()
        for config in configs:
            if "ssl" in config:
                return True

        return False

    log.info("Unable to determine the if RGW gateway is secure.")
    return None


def get_all_in_dir(path):
    all = []

    for dirName, subdirList, fileList in os.walk(path):
        log.info("%s" % dirName)
        log.info("dir_name: %s" % dirName)
        for fname in fileList:
            log.info("filename: %s" % os.path.join(dirName, fname))
            all.append(os.path.join(dirName, fname))
        log.info("----------------")

    return all


def gen_bucket_name_from_userid(user_id, rand_no=0):
    log.info("generating bucket name or basedir to create")
    # As per S3 and Swift bucket naming rules only lowercase letters, numbers, dots (.), and hyphens (-) are allowed
    if "$" in user_id or ":" in user_id:
        user_id = user_id.replace("$", ".").replace(":", "-")

    # BZ1942136 : In pacific,bucket creation with underscore( _ ) fails with 'InvalidBucketName'
    bucket_name_to_create = user_id + "-" + BUCKET_NAME_PREFIX + "-" + str(rand_no)
    log.info("bucket or basedir name to create generated: %s" % bucket_name_to_create)
    return bucket_name_to_create


def gen_s3_object_name(bucket_name, rand_no=0):
    log.info("generating s3 object name to create")
    s3_object_name_to_create = (
        S3_OBJECT_NAME_PREFIX + "_" + bucket_name + "_" + str(rand_no)
    )
    log.info("s3 object name to create generated: %s" % s3_object_name_to_create)
    return s3_object_name_to_create


def create_psuedo_dir(s3_pseudo_dir, bucket):
    """
    creates a psuedo directory object structure
    :param s3_pseudo_dir_name: name of the pseudo structure to create
    :param bucket: S3Bucket object
    """
    s3_pseudo_dir_created = bucket.put_object(Key=s3_pseudo_dir + "/")
    s3_pseudo_dir_name = s3_pseudo_dir + "/"
    print(s3_pseudo_dir_name)
    return s3_pseudo_dir_created, s3_pseudo_dir_name


def gen_s3_pseudo_object_name(pseudo_dir_name, rand_no=0):
    """
    creates an s3 object in a pseudo directory
    :param s3_pseudo_dir_name: name of the pseudo structure
    :return: s3_pseudo_object_name_to_create
    """
    log.info("generating s3 pseudo object name to create")
    s3_pseudo_object_name_to_create = (
        pseudo_dir_name + "/" + S3_OBJECT_NAME_PREFIX + "_" + str(rand_no)
    )
    log.info(
        "s3 pseudo object name to create generated: %s"
        % s3_pseudo_object_name_to_create
    )
    return s3_pseudo_object_name_to_create


class HttpResponseParser(object):
    def __init__(self, http_response):
        log.info("begin response ----------------------")
        log.info("http reponse:\n%s" % http_response)
        log.info("end response ----------------------")

        self.metadata = http_response["ResponseMetadata"]
        log.info("metadata: %s" % self.metadata)

        self.headers = self.metadata["HTTPHeaders"]
        log.info("headers: %s" % self.headers)

        self.status_code = self.metadata["HTTPStatusCode"]
        log.info("status code: %s" % self.status_code)

        self.error = http_response.get("Error", None)
        log.info("Error: %s" % self.error)


def merge_two_dicts(x, y):
    """Given two dicts, merge them into a new dict as a shallow copy."""
    z = x.copy()
    z.update(y)
    return z


def gen_access_key_secret_key(base_str, access_key_len=20, secret_key_len=40):
    # consider base_str as user_id
    log.info("generating access_key and secret_key")
    log.info("base_str: %s" % base_str)
    log.info("access_key_len=%s; secret_key_len=%s" % (access_key_len, secret_key_len))

    generate = lambda len: "".join(
        random.choice(base_str + string.ascii_uppercase + string.digits)
        for x in range(len)
    )

    access_key = generate(access_key_len)
    log.info("access_key: %s" % access_key)
    secret_key = generate(secret_key_len)
    log.info("secret_key: %s" % secret_key)

    return {"access_key": access_key, "secret_key": secret_key}


def validate_unit(min_u, max_u, min_s, max_s):
    unit = {"K": 1024, "M": 1024 * 1024, "G": 1024 * 1024 * 1024}
    min_u = unit.get(min_u)
    max_u = unit.get(max_u)
    min_size = min_u * min_s
    max_size = max_u * max_s
    if min_size > max_size:
        raise Exception("MIN size and MAX size is not defined correctly in yaml")
    else:
        return min_size, max_size


def make_mapped_sizes(config):
    log.info("did not get mapped sizes")
    min = config.objects_size_range["min"]
    max = config.objects_size_range["max"]
    unit = "K"
    if type(min) and type(max) is str:
        min_unit = min[-1]  # gives min unit
        max_unit = max[-1]  # gives max unit
        min = int(min[:-1])  # gives min number
        max = int(max[:-1])  # gives max number
        min, max = validate_unit(min_unit, max_unit, min, max)

    elif type(min) is not str and type(max) is str:
        min_unit = max[-1]  # gives min unit
        max_unit = max[-1]  # gives max unit
        max = int(max[:-1])  # gives max number
        min, max = validate_unit(min_unit, max_unit, min, max)

    elif type(min) is str and type(max) is not str:
        min_unit = min[-1]  # gives min unit
        max_unit = min[-1]  # gives max unit
        min = int(min[:-1])  # gives min number
        min, max = validate_unit(min_unit, max_unit, min, max)

    else:
        min, max = validate_unit(unit, unit, min, max)

    mapped_sizes = {i: (get_file_size(min, max)) for i in range(config.objects_count)}
    log.info("mapped_sizes: %s" % mapped_sizes)
    return mapped_sizes


"""
d = {'ResponseMetadata': {'HTTPStatusCode': 404, 'RetryAttempts': 0, 'HostId': '',
                          'RequestId': 'tx00000000000000000008b-005ab40ca0-104b-default',
                          'HTTPHeaders': {'date': 'Thu, 22 Mar 2018 20:05:52 GMT', 'content-length': '285',
                                          'x-amz-request-id': 'tx00000000000000000008b-005ab40ca0-104b-default',
                                          'content-type': 'application/xml', 'accept-ranges': 'bytes'}},
     'Error': {'Message': 'The bucket policy does not exist', 'Code': 'NoSuchBucketPolicy',
               'BucketName': 'mariaq.110.bucky.1'}}
"""


def get_realm_source_zone_info():
    op = exec_shell_cmd("radosgw-admin sync status")
    lst = list(op.split("\n"))
    for l in lst:
        if "realm" in l:
            realm = l[l.find("(") + 1 : l.find(")")]
        if "data sync source" in l:
            source_zone = l[l.find("(") + 1 : l.find(")")]
    return realm, source_zone


def get_sync_status_info(search_param):
    op = exec_shell_cmd("radosgw-admin sync status")
    lines = list(op.split("\n"))
    for line in lines:
        if search_param in line:
            resp_name = line[line.find("(") + 1 : line.find(")")]
            break
    return resp_name


def check_bucket_sync(name):
    _, source_zone = get_realm_source_zone_info()
    log.info(f"Source zone name: {source_zone}")
    cmd = f"radosgw-admin bucket sync run --bucket={name} --source-zone={source_zone}"
    out = exec_shell_cmd(cmd)
    return out


def wait_till_bucket_synced(name, timeout=120, interval=5):
    """Wait until the bucket reports synchronized."""
    cmd = f"radosgw-admin bucket sync status --bucket {name}"
    end_time = datetime.datetime.now() + datetime.timedelta(seconds=timeout)
    while end_time > datetime.datetime.now():
        time.sleep(interval)
        result = exec_shell_cmd(cmd)
        if not "behind shards" in result:
            return True
    return False


def get_hostname_ip(ssh_con=None):
    try:
        if ssh_con is not None:
            stdin, stdout, stderr = ssh_con.exec_command("hostname")
            hostname = stdout.readline().strip()
            ip = socket.gethostbyname(str(hostname))
        else:
            hostname = socket.gethostname()
            ip = socket.gethostbyname(hostname)
        log.info("Hostname : %s  " % hostname)
        log.info("IP : %s" % ip)
        return hostname, ip
    except Exception as e:
        log.error(e)
        log.error("unable to get Hostname and IP")


def cmp(val1, val2):
    return (val1 > val2) - (val1 < val2)


def get_ceph_version():
    """
    get the current ceph version
    """
    log.info("get ceph version")
    ceph_version = exec_shell_cmd("sudo ceph version")
    version_id, version_name = ceph_version.split()[2], ceph_version.split()[4]
    return version_id, version_name


def _ceph_version_tuple(version_str):
    """Parse '20.2.2-123.el9cp' or '19.1.3' into (20, 2, 2)."""
    parts = []
    for part in str(version_str).split("-")[0].split("."):
        try:
            parts.append(int(part))
        except ValueError:
            break
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def check_ceph_version():
    """
    Return running ceph version as (X, Y, Z), ignoring -build suffix.

    Example: '20.2.2-123.el9cp' -> (20, 2, 2)
    """
    try:
        ceph_version_id, _ = get_ceph_version()
    except Exception:
        log.info("could not get ceph version")
        return None
    log.info(f"ceph version: {ceph_version_id}")
    if not ceph_version_id:
        return None
    current = _ceph_version_tuple(ceph_version_id)
    log.info(f"parsed ceph version: {current}")
    return current


def is_known_issue_version(expected_version, issue_id=None, op="=="):
    """
    Check current ceph version against a known-issue release using op.

    :param expected_version: X.Y.Z to compare against, e.g. "20.2.2" or "19.1.3"
    :param issue_id: optional tracker id to log when matched
    :param op: "==", "!=", ">", ">=", "<", "<="
    :return: True if comparison holds (treat as known issue), else False
    """
    current = check_ceph_version()
    if not current:
        return False
    expected = _ceph_version_tuple(expected_version)
    ops = {
        "==": current == expected,
        "!=": current != expected,
        ">": current > expected,
        ">=": current >= expected,
        "<": current < expected,
        "<=": current <= expected,
    }
    if op not in ops:
        raise TestExecError(f"unsupported version op: {op}")
    matched = ops[op]
    log.info(f"version check {current} {op} {expected}: {matched}")
    if matched and issue_id:
        log.info(f"Known issue {issue_id}: ceph {op} {expected_version}")
    return matched


def get_ceph_status():
    """
    get the ceph cluster status and health
    """
    log.info("get ceph status")
    ceph_status = exec_shell_cmd("sudo ceph status")
    if "HEALTH_ERR" in ceph_status or "large omap objects" in ceph_status:
        return False
    return True


def check_dbr_support():
    # checks if the cluster version is greater than 5.3 or not
    ceph_version_id, _ = get_ceph_version()
    ceph_version_id = ceph_version_id.split("-")
    ceph_version_id = ceph_version_id[0].split(".")

    if (
        float(ceph_version_id[0]) == 16
        and float(ceph_version_id[1]) >= 2
        and float(ceph_version_id[2]) >= 10
    ):
        return True
    else:
        return False


def is_cluster_primary():
    # checks if the cluster is primary or not
    # if primary return True or return False if not, assume as secondary
    log.info("verify if cluster is primary or not")
    ceph_version = exec_shell_cmd("ceph version").split()[4]
    if ceph_version == "pacific":
        cmd = " ceph orch ps | grep rgw"
        out = exec_shell_cmd(cmd)
        rgw_process_name = out.split()[0]
        out = exec_shell_cmd(
            f"ceph config set client.{rgw_process_name} rgw_sync_lease_period 120"
        )
        cmd = " ceph orch ls | grep rgw"
        out = exec_shell_cmd(cmd)
        rgw_name = out.split()[0]
        exec_shell_cmd(f"ceph orch restart {rgw_name}")
        time.sleep(20)
    cmd = "sudo radosgw-admin sync status"
    out = exec_shell_cmd(cmd)
    if "zone is master" in out:
        log.info("cluster is primary")
        return True
    log.info("cluster is not primary")
    return False


def is_cluster_multisite():
    """
    checks if the cluster is single site or multisite
    return: True is multisite else False for single site
    """
    log.info("verify if the cluster is singlesite or multisite")
    cmd = "sudo radosgw-admin sync status"
    out = exec_shell_cmd(cmd)
    if "realm  ()" in out:
        log.info("the cluster is single site")
        return False
    elif "data sync source" in out:
        log.info("the cluster is multisite")
        return True
    else:
        log.info("the cluster is multi realm")
        return False


def disable_async_data_notifications():
    """
    This function will disable the async notification
    by setting rgw_data_notify_interval_msec=0. This will test at level 20,
    the rgw log does not show 'notifying datalog change' entries
    """
    rgw_log_path = "sudo ls -t /var/log/ceph/*/ceph-client.rgw* | head -1"
    out = exec_shell_cmd(rgw_log_path)
    rgw_log_file = out.rstrip("\n")
    search_string = "notifying datalog change"
    if not (search_string in open(rgw_log_file, encoding="latin1").read()):
        return True
    return False


def add_service2_sdk_extras(sdk_file_location=None):
    """
    download service-2.sdk-extras.json into botocore python module path
    """
    log.info(
        "downloading service-2.sdk-extras.json to enable extra functionality supported by Ceph Extension"
    )
    botocore_paths = botocore.__path__
    log.info(f"botocore python module path: {botocore_paths[0]}")
    extras_json_path = (
        f"{botocore_paths[0]}/data/s3/2006-03-01/service-2.sdk-extras.json"
    )
    if sdk_file_location is None:
        sdk_file_location = "https://github.com/boto/botocore/blob/develop/botocore/data/s3/2006-03-01/service-2.json?raw=true"
    exec_shell_cmd(f"sudo curl -o {extras_json_path} -L {sdk_file_location}")
    log.info(f"service-2.sdk-extras.json is downloaded to {extras_json_path}")
    log.info("sleeping for 5 seconds")
    time.sleep(5)
    return True


def get_rgw_ip(master_zone=True):
    """
    returns primary/secondary cluster rgw node ip based on master_zone True/False
    """
    out = exec_shell_cmd("radosgw-admin zonegroup get")
    zonegroup_json = json.loads(out)
    master_zone_id = zonegroup_json["master_zone"]
    for zone in zonegroup_json["zones"]:
        if (zone["id"] == master_zone_id and master_zone is True) or (
            zone["id"] != master_zone_id and master_zone is False
        ):
            rgw_endpoint_url = zone["endpoints"][0]
            parse_result = urlparse(rgw_endpoint_url)
            return parse_result.hostname
    return False


def get_rgw_ip_zone(zone_name):
    """
    returns the IP of a given site
    """
    out = exec_shell_cmd("radosgw-admin zonegroup get")
    zonegroup_json = json.loads(out)
    for zone in zonegroup_json["zones"]:
        if zone["name"] == zone_name:
            rgw_endpoint_url = zone["endpoints"][0]
            parse_result = urlparse(rgw_endpoint_url)
            return parse_result.hostname


def get_localhost_ip_address():
    """
    returns the public ip address of local host
    """
    out = exec_shell_cmd("ip -o -f inet addr show | awk '/scope global/ {print $4}'")
    ip_addr = out.strip().split("/")[0]
    return ip_addr


def search_for_string_in_rgw_logs(search_string, ssh_con):
    """
    This function will search for the specified string in debug_rgw 20 enabled logs
    """
    rgw_log_path = "sudo bash -c 'ls -t /var/log/ceph/*/ceph-client.rgw* | head -1'"
    log.info(f"executing command: {rgw_log_path}")
    stdin, stdout, stderr = ssh_con.exec_command(rgw_log_path)
    cmd_output = str(stdout.read().decode())
    log.info(f"command output: {cmd_output}")
    if cmd_output == "":
        log.error(f"stderr: {stderr.read()}")
        raise Exception("no rgw log file found")
    rgw_log_file = cmd_output.strip("\n")

    cat_command = f"sudo bash -c 'cat {rgw_log_file} | grep -C 300 \"{search_string}\"'"
    log.info(f"executing command: {cat_command}")
    stdin, stdout, stderr = ssh_con.exec_command(cat_command)
    cmd_output = str(stdout.read().decode())
    log.info(f"command output: {cmd_output}")

    if search_string in cmd_output:
        return True
    return False


def restart_rgw(restart_all=False, ssh_con=None):
    """
    This method restarts all rgw daemons on the specified site
    """
    ceph_orch_ls_cmd = "ceph orch ls --service-type rgw -f json"
    if ssh_con:
        rgw_orch_ls_out = remote_exec_shell_cmd(
            ssh_con, ceph_orch_ls_cmd, return_output=True
        )
    else:
        rgw_orch_ls_out = exec_shell_cmd(ceph_orch_ls_cmd)
    rgw_orch_ls_json = json.loads(rgw_orch_ls_out)
    for index in range(len(rgw_orch_ls_json)):
        rgw_service_name = rgw_orch_ls_json[index]["service_name"]
        restart_cmd = f"ceph orch restart {rgw_service_name}"
        if ssh_con:
            remote_exec_shell_cmd(ssh_con, restart_cmd, return_output=False)
        else:
            exec_shell_cmd(restart_cmd)
        if not restart_all:
            break


def get_rgw_endpoint_url(ssh_con=None):
    """
    This method returns endpoint url of rgw daemon in the form of https://hostname:port
    """
    "ceph orch ls --service_type=rgw --format json"
    ceph_orch_ls_cmd = "ceph orch ls --service-type rgw -f json"
    if ssh_con:
        rgw_orch_ls_out = remote_exec_shell_cmd(
            ssh_con, ceph_orch_ls_cmd, return_output=True
        )
    else:
        rgw_orch_ls_out = exec_shell_cmd(ceph_orch_ls_cmd)
    rgw_orch_ls_json = json.loads(rgw_orch_ls_out)
    rgw_service_json = rgw_orch_ls_json[0]
    if rgw_service_json.get("spec", {}).get("ssl", False):
        endpoint_proto = "https"
    else:
        endpoint_proto = "http"
    endpoint_port = rgw_service_json["status"]["ports"][0]

    if rgw_service_json["placement"].get("hosts"):
        endpoint_hostname_or_ip = rgw_service_json["placement"].get("hosts")[0]
    elif rgw_service_json["placement"].get("label"):
        ceph_orch_host_ls_cmd = f"ceph orch host ls --label {rgw_service_json['placement'].get('label', 'rgw')} -f json"
        if ssh_con:
            rgw_orch_host_ls_out = remote_exec_shell_cmd(
                ssh_con, ceph_orch_host_ls_cmd, return_output=True
            )
        else:
            rgw_orch_host_ls_out = exec_shell_cmd(ceph_orch_host_ls_cmd)
        rgw_orch_host_ls_json = json.loads(rgw_orch_host_ls_out)
        endpoint_hostname_or_ip = rgw_orch_host_ls_json[0]["addr"]
    else:
        raise Exception(
            "not found either label or host under placement in ceph orch ls output"
        )

    endpoint_url = f"{endpoint_proto}://{endpoint_hostname_or_ip}:{endpoint_port}"
    log.info(f"RGW endpoint url from ceph orch ls: {endpoint_url}")
    return endpoint_url


def install_configure_dnsmasq(domain, ip_address):
    """
    This method installs and configures dnsmasq for wildcard dns resolution.
    also configures loopback namespace in /etc/resolve.conf for dns resolution to work properly
    """

    out = exec_shell_cmd("rpm -q dnsmasq || sudo yum install -y dnsmasq")
    if out is False:
        raise Exception("dnsmasq installation failed")

    # Configuration variables
    conf_file = "/etc/dnsmasq.conf"

    # The dnsmasq syntax for a domain and all its subdomains
    wildcard_line = f"address=/{domain}/{ip_address}\n"
    wildcard_line_localhost = "address=/localhost/127.0.0.1\n"

    conf_file_content = exec_shell_cmd(f"cat {conf_file} | grep -v ^# | grep -v ^$")
    # Append the wildcard resolution line if not already exist
    with open(conf_file, "a") as file:
        if wildcard_line in conf_file_content:
            log.info(f"'{wildcard_line}' already exist")
        else:
            file.write(wildcard_line)
        if wildcard_line_localhost in conf_file_content:
            log.info(f"'{wildcard_line_localhost}' already exist")
        else:
            file.write(wildcard_line_localhost)
    print(f"Successfully added wildcard for {domain} to {conf_file}.")

    # Add the nameserver for loopback as the first active line
    resolve_conf_file = "/etc/resolv.conf"
    nameserver_line = "nameserver 127.0.0.1"
    resolve_conf_file_content = exec_shell_cmd(f"cat {resolve_conf_file}")
    resolve_conf_file_content = resolve_conf_file_content.strip()
    if nameserver_line not in resolve_conf_file_content:
        resolve_conf_file_content = f"{nameserver_line}\n{resolve_conf_file_content}"
    with open(resolve_conf_file, "w") as file:
        file.write(resolve_conf_file_content)
    print(
        f"Successfully added namespace localhost as first active line to {resolve_conf_file}."
    )

    # Restart the dnsmasq service to apply changes
    out = exec_shell_cmd("sudo systemctl restart dnsmasq")
    if out is False:
        raise Exception("dnsmasq restart failed")
