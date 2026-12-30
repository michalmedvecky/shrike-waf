"""rclone against the lab's file-storage apps (Debian's rclone package).

The remotes are given to rclone in environment variables only
(RCLONE_CONFIG_<NAME>_...), so no rclone configuration file is written:

  dav   WebDAV on dav.lab.test (hacdias/webdav)
  dufs  WebDAV on dufs.lab.test (dufs)
  s3    S3 on s3.lab.test (SeaweedFS)

`sync` is the "sync" entry of accounts.json, written by seed.py: the
account name, its password and the password in rclone's obscured form, and
the S3 key pair. Every request goes to the lab's own nginx.
"""

import os
import subprocess

REMOTES = ("dav", "dufs", "s3")


def environment(sync, workdir):
    env = dict(os.environ)
    # A configuration file that does not exist: rclone then reads the
    # remotes from the variables below only.
    env["RCLONE_CONFIG"] = os.path.join(workdir, "none.conf")
    for name, url in (("DAV", "http://dav.lab.test/"), ("DUFS", "http://dufs.lab.test/")):
        env.update({
            f"RCLONE_CONFIG_{name}_TYPE": "webdav",
            f"RCLONE_CONFIG_{name}_URL": url,
            f"RCLONE_CONFIG_{name}_VENDOR": "other",
            f"RCLONE_CONFIG_{name}_USER": sync["user"],
            f"RCLONE_CONFIG_{name}_PASS": sync["obscured"],
        })
    env.update({
        "RCLONE_CONFIG_S3_TYPE": "s3",
        "RCLONE_CONFIG_S3_PROVIDER": "SeaweedFS",
        "RCLONE_CONFIG_S3_ENDPOINT": "http://s3.lab.test",
        "RCLONE_CONFIG_S3_ACCESS_KEY_ID": sync["s3_key"],
        "RCLONE_CONFIG_S3_SECRET_ACCESS_KEY": sync["s3_secret"],
    })
    return env


def run(args, env, bind=None, timeout=180):
    """Runs `rclone ARGS`; returns (exit status, stdout). Status -1: timed out."""
    cmd = ["rclone", "--retries", "1", "--low-level-retries", "2", "--contimeout", "10s", "--timeout", "30s"]
    if bind:
        cmd += ["--bind", bind]
    try:
        p = subprocess.run(cmd + list(args), env=env, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return -1, ""
    return p.returncode, p.stdout


def obscure(password):
    """The password in the form rclone's configuration expects."""
    return subprocess.run(["rclone", "obscure", "-"], input=password, capture_output=True, text=True,
                          check=True).stdout.strip()
