#!/usr/bin/env python3
"""Reproducible isolated Docker lab driver.

Creates a disposable Compose project, exercises the hardened stack, and writes
sanitized results. Prints no credentials, query logs, or full container inspect
output. Does not change host Docker daemon configuration or host firewall rules.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import traceback
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_DIR = Path(__file__).resolve().parent
COMPOSE_FILE = REPO_ROOT / "compose.local.yaml"
APP_DOCKERFILE = REPO_ROOT / "Dockerfile"
GUARD_DOCKERFILE = REPO_ROOT / "deploy" / "security" / "Dockerfile.guard"
MIGRATE_SCRIPT = SCRIPT_DIR / "migrate-volume-ownership.sh"
FIXTURE_SCRIPT = SCRIPT_DIR / "create-lab-fixture.ts"
PROBES_SCRIPT = SCRIPT_DIR / "lab-probes.py"
PRELOAD_SCRIPT = SCRIPT_DIR / "lab-preload.mjs"
EGRESS_SCRIPT = SCRIPT_DIR / "lab-egress.mjs"

DEFAULT_APP_IMAGE = "dns-worker-security-lab:20261216"
DEFAULT_GUARD_IMAGE = "dns-worker-security-guard-lab:20261216"
DEFAULT_PORT = 18080
PROJECT_PREFIX = "dwpsec"
HELPER_IMAGE = (
    "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
)
CANARY_IP = "172.30.53.3"
CANARY_PORT = 18443
BRIDGE_GATEWAY = "172.30.53.1"
FORBIDDEN_PROJECTS = {
    "dns-worker",
    "dns_worker",
    "dnsworker",
    "production",
    "prod",
    "host110",
    "watchtower",
    "shadowbox",
}
FORBIDDEN_PORTS = {53, 80, 443, 853, 10080, 10081}
PROD_IMAGE_NAMES = {
    "dns-worker-local",
    "dns-worker-guard",
    "dns-worker",
    "hugokoo/dns-worker",
}
PROD_DIR_MARKERS = (
    "/home/ht/dns-worker",
    "/var/lib/docker/volumes/dns-worker_dns_worker_",
)
JWT_RE = re.compile(r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
HEX64_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
PROJECT_RE = re.compile(r"^dwpsec[A-Za-z0-9_-]*$")
IMAGE_RE = re.compile(r"^[A-Za-z0-9._:/@-]+$")

SQL_HELPER = r"""
import { Database } from "bun:sqlite";
const spec = JSON.parse(await Bun.stdin.text());
const db = new Database("/var/lib/dns-worker/dns_worker.sqlite");
db.exec("PRAGMA busy_timeout = 5000");
const out = { ok: true };
if (spec.op === "count_logs") {
  out.count = db.query("SELECT COUNT(*) AS n FROM logs").get().n;
} else if (spec.op === "revoke_ap") {
  db.exec("UPDATE access_points SET token = lower(hex(randomblob(13))), updated_at = CAST(strftime('%s','now') AS INTEGER)");
  out.updated = db.query("SELECT COUNT(*) AS n FROM access_points").get().n;
} else if (spec.op === "restore_ap") {
  if (typeof spec.token !== "string" || spec.token.length < 26) throw new Error("restore requires token");
  db.query("UPDATE access_points SET token = ?, updated_at = CAST(strftime('%s','now') AS INTEGER)").run(spec.token);
  out.updated = db.query("SELECT COUNT(*) AS n FROM access_points").get().n;
} else if (spec.op === "delete_sessions") {
  out.deleted = db.query("SELECT COUNT(*) AS n FROM sessions").get().n;
  db.exec("DELETE FROM sessions");
} else if (spec.op === "drop_access_points") {
  db.exec("PRAGMA foreign_keys = OFF");
  db.exec("DROP TABLE access_points");
} else {
  throw new Error("unknown sql op");
}
db.close();
console.log(JSON.stringify(out));
""".strip()

CANARY_CODE = (
    'Bun.serve({hostname:"0.0.0.0",port:18443,'
    'fetch(){return new Response("lab-canary")}})'
)


class LabError(RuntimeError):
    pass


def sanitize_text(value: str) -> str:
    text = JWT_RE.sub("[redacted-jwt]", value)
    text = HEX64_RE.sub("[redacted-hex]", text)
    return text


def default_project() -> str:
    return f"{PROJECT_PREFIX}{int(time.time())}{os.getpid()}"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the disposable isolated DNS Worker Docker lab."
    )
    parser.add_argument("--directory", required=True, help="New absolute disposable lab directory")
    parser.add_argument("--project", default=None, help="Compose project; must start with dwpsec")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Host loopback HTTP port")
    parser.add_argument("--skip-build", action="store_true", help="Reuse existing local lab images")
    parser.add_argument("--app-image", default=DEFAULT_APP_IMAGE)
    parser.add_argument("--guard-image", default=DEFAULT_GUARD_IMAGE)
    return parser.parse_args(argv)


def require_linux() -> None:
    if not sys.platform.startswith("linux"):
        raise LabError("isolated lab driver requires a Linux Docker host")


def validate_directory(raw: str) -> Path:
    if not os.path.isabs(raw):
        raise LabError("--directory must be an absolute path")
    if any(marker in raw for marker in PROD_DIR_MARKERS):
        raise LabError("refusing production directory")
    path = Path(raw)
    if path.exists() or path.is_symlink():
        raise LabError("--directory must be a new path that does not exist")
    parent = path.parent
    if not parent.exists() or not parent.is_dir():
        raise LabError("--directory parent must already exist")
    resolved = parent.resolve() / path.name
    if resolved.exists() or resolved.is_symlink():
        raise LabError("--directory must be a new path that does not exist")
    if any(marker in str(resolved) for marker in PROD_DIR_MARKERS):
        raise LabError("refusing production directory")
    return path


def validate_project(name: str) -> str:
    if name in FORBIDDEN_PROJECTS or name.lower() in FORBIDDEN_PROJECTS:
        raise LabError("refusing production or reserved Compose project name")
    if not PROJECT_RE.fullmatch(name):
        raise LabError("project must use the dwpsec prefix and [A-Za-z0-9_-] characters")
    if name.startswith("dns-worker"):
        raise LabError("refusing production Compose project prefix")
    return name


def validate_port(port: int) -> int:
    if port in FORBIDDEN_PORTS or port < 1024 or port > 65535:
        raise LabError("lab port must be a high host port and must not reuse production listeners")
    return port


def validate_image(ref: str, kind: str) -> str:
    if not IMAGE_RE.fullmatch(ref):
        raise LabError(f"{kind} image reference contains unsupported characters")
    name = ref.split("@", 1)[0].split(":", 1)[0]
    if name in PROD_IMAGE_NAMES:
        raise LabError(f"refusing production {kind} image name")
    expected = "dns-worker-security-lab" if kind == "app" else "dns-worker-security-guard-lab"
    if name != expected:
        raise LabError(f"{kind} image must use the isolated lab tag family {expected}")
    return ref


class CommandRunner:
    def __init__(self, lab_dir: Path) -> None:
        self.lab_dir = lab_dir
        self.results_dir = lab_dir / "results"
        self.log_path = self.results_dir / "driver.log"

    def log(self, message: str) -> None:
        line = sanitize_text(message)
        print(line, flush=True)
        if self.results_dir.is_dir():
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")

    def run(
        self,
        cmd: list[str],
        *,
        timeout: int,
        check: bool = True,
        input_text: str | None = None,
        env: dict[str, str] | None = None,
        cwd: Path | None = None,
        log_name: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        display = log_name or " ".join(cmd[:4])
        self.log(f"+ {sanitize_text(display)} (timeout {timeout}s)")
        try:
            completed = subprocess.run(
                cmd,
                input=input_text,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
                cwd=str(cwd) if cwd else None,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise LabError(f"command timed out: {sanitize_text(display)}") from exc
        if check and completed.returncode != 0:
            stderr = sanitize_text((completed.stderr or "")[-2000:])
            stdout = sanitize_text((completed.stdout or "")[-1000:])
            raise LabError(
                f"command failed ({completed.returncode}): {sanitize_text(display)}"
                + (f"\n{stderr}" if stderr else "")
                + (f"\n{stdout}" if stdout else "")
            )
        return completed


class IsolatedLab:
    def __init__(self, args: argparse.Namespace) -> None:
        self.directory = validate_directory(args.directory)
        self.project = validate_project(args.project or default_project())
        self.port = validate_port(args.port)
        self.app_image = validate_image(args.app_image, "app")
        self.guard_image = validate_image(args.guard_image, "guard")
        self.skip_build = bool(args.skip_build)
        self.created_directory = False
        self.created_volumes: list[str] = []
        self.owned_containers: list[str] = []
        self.compose_created = False
        self.cleanup_done = False
        self.fixture_token = ""
        self.results: dict[str, Any] = {
            "pass": False,
            "project": self.project,
            "port": self.port,
            "app_image": self.app_image,
            "guard_image": self.guard_image,
            "skip_build": self.skip_build,
            "steps": [],
        }
        self.runner = CommandRunner(self.directory)
        self.data_vol = f"{self.project}_dns_worker_data"
        self.config_vol = f"{self.project}_dns_worker_config"
        self.guard_vol = f"{self.project}_dns_worker_guard"
        self.network = f"{self.project}_dns_worker_egress"
        self.canary_name = f"{self.project}-canary"
        self.nomarker_name = f"{self.project}-nomarker"
        self.dummy_data_vol = f"{self.project}_nomarker_data"
        self.dummy_config_vol = f"{self.project}_nomarker_config"

    def compose_base(self) -> list[str]:
        return [
            "docker",
            "compose",
            "--project-directory",
            str(self.directory),
            "--project-name",
            self.project,
            "--env-file",
            str(self.directory / "private.env"),
            "-f",
            str(COMPOSE_FILE),
            "-f",
            str(self.directory / "lab.override.yaml"),
        ]

    def compose(self, extra: list[str], *, timeout: int, check: bool = True, log_name: str | None = None):
        return self.runner.run(
            self.compose_base() + extra,
            timeout=timeout,
            check=check,
            log_name=log_name or ("docker compose " + " ".join(extra)),
        )

    def docker(self, extra: list[str], *, timeout: int, check: bool = True, input_text: str | None = None, log_name: str | None = None):
        return self.runner.run(
            ["docker", *extra],
            timeout=timeout,
            check=check,
            input_text=input_text,
            log_name=log_name or ("docker " + " ".join(extra[:3])),
        )

    def record(self, name: str, ok: bool, **extra: Any) -> None:
        step = {"name": name, "pass": ok, **extra}
        self.results["steps"].append(step)
        self.runner.log(("PASS " if ok else "FAIL ") + name)
        if not ok:
            raise LabError(f"step failed: {name}")

    def write_results(self) -> None:
        results_dir = self.directory / "results"
        if not results_dir.is_dir():
            return
        payload = json.dumps(self.results, indent=2, sort_keys=True)
        (results_dir / "summary.json").write_text(payload + "\n", encoding="utf-8")

    def ensure_tools(self) -> None:
        for binary in ("docker", "python3"):
            if shutil.which(binary) is None:
                raise LabError(f"{binary} is required")
        if shutil.which("npx") is None and shutil.which("node") is None:
            raise LabError("Node 22 with npm dependencies is required to create the fixture")
        compose = self.docker(["compose", "version"], timeout=20, log_name="docker compose version")
        if "v2" not in (compose.stdout + compose.stderr) and "Docker Compose version" not in (compose.stdout + compose.stderr):
            raise LabError("Docker Compose v2 is required")
        info = self.docker(["info", "--format", "{{.ServerVersion}}"], timeout=20, log_name="docker info")
        if not info.stdout.strip():
            raise LabError("Docker daemon is not available")
        self.record("tools", True, compose=True)

    def create_fixture(self) -> None:
        env = os.environ.copy()
        env["npm_config_ignore_scripts"] = "true"
        npx = shutil.which("npx") or "npx"
        completed = self.runner.run(
            [npx, "--no-install", "tsx", str(FIXTURE_SCRIPT), str(self.directory)],
            timeout=180,
            env=env,
            cwd=REPO_ROOT,
            log_name="npx tsx create-lab-fixture.ts <labdir>",
        )
        self.created_directory = True
        self.runner.results_dir = self.directory / "results"
        (self.directory / "results").mkdir(mode=0o700, exist_ok=True)
        (self.directory / "backups").mkdir(mode=0o700, exist_ok=True)
        required = [
            self.directory / "client.json",
            self.directory / "jwks.json",
            self.directory / "data" / "dns_worker.sqlite",
            self.directory / "data" / ".jwt_secret",
            self.directory / "data" / "snapshots" / "synthetic-encrypted.json",
            self.directory / "config" / "README",
        ]
        missing = [str(path.relative_to(self.directory)) for path in required if not path.is_file()]
        if missing:
            raise LabError("fixture is missing expected files")
        client = json.loads((self.directory / "client.json").read_text(encoding="utf-8"))
        token = client.get("apToken")
        if not isinstance(token, str) or len(token) < 26:
            raise LabError("fixture client state is incomplete")
        self.fixture_token = token
        # Drop in-memory JWT material we do not need on the host command line.
        client.clear()
        self.record("fixture", True, created=True)
        _ = completed

    def write_lab_files(self) -> None:
        shutil.copy2(PRELOAD_SCRIPT, self.directory / "lab-preload.mjs")
        shutil.copy2(EGRESS_SCRIPT, self.directory / "lab-egress.mjs")
        os.chmod(self.directory / "lab-preload.mjs", 0o644)
        os.chmod(self.directory / "lab-egress.mjs", 0o644)
        env_text = "\n".join(
            [
                "PUBLIC_DOH_ORIGIN=https://dns.example.com",
                "ADMIN_WEB_ORIGIN=https://admin.example.com",
                "CF_ACCESS_TEAM_DOMAIN=fixture.cloudflareaccess.com",
                "CF_ACCESS_AUD=" + ("a" * 64),
                "CF_ACCESS_BOOTSTRAP_EMAIL=fixture@example.com",
                f"DNS_WORKER_LOCAL_PORT={self.port}",
                "",
            ]
        )
        env_path = self.directory / "private.env"
        env_path.write_text(env_text, encoding="utf-8")
        os.chmod(env_path, 0o600)
        override = f"""services:
  egress-guard:
    image: {self.guard_image}
    restart: "no"
    labels:
      com.centurylinklabs.watchtower.enable: "false"
      dns-worker.security.lab: "true"
  dns-worker:
    image: {self.app_image}
    restart: "no"
    labels:
      com.centurylinklabs.watchtower.enable: "false"
      dns-worker.security.lab: "true"
    environment:
      BUN_OPTIONS: "--preload /lab/lab-preload.mjs"
    volumes:
      - ./lab-preload.mjs:/lab/lab-preload.mjs:ro
      - ./jwks.json:/lab/jwks.json:ro
      - ./lab-egress.mjs:/lab/lab-egress.mjs:ro
"""
        (self.directory / "lab.override.yaml").write_text(override, encoding="utf-8")
        self.record("lab-files", True)

    def build_images(self) -> None:
        if self.skip_build:
            for image in (self.app_image, self.guard_image, HELPER_IMAGE):
                self.docker(["image", "inspect", image], timeout=30, log_name="docker image inspect <lab image>")
            self.record("images", True, built=False)
            return
        self.docker(
            ["build", "--file", str(APP_DOCKERFILE), "--tag", self.app_image, str(REPO_ROOT)],
            timeout=2400,
            log_name="docker build canonical app Dockerfile",
        )
        self.docker(
            ["build", "--file", str(GUARD_DOCKERFILE), "--tag", self.guard_image, str(REPO_ROOT)],
            timeout=1800,
            log_name="docker build guard Dockerfile",
        )
        # BuildKit may keep FROM layers only in its build cache, not the local
        # image store. Fetch this exact digest before entering offline migration.
        self.docker(["pull", HELPER_IMAGE], timeout=180, log_name="docker pull pinned Debian migration helper")
        self.docker(["image", "inspect", HELPER_IMAGE], timeout=30, log_name="docker image inspect pinned Debian helper")
        self.record("images", True, built=True)

    def assert_fresh_resources(self) -> None:
        existing = self.docker(["ps", "-aq", "--filter", f"label=com.docker.compose.project={self.project}"], timeout=20, log_name="check isolated project has no containers")
        if existing.stdout.strip():
            raise LabError("refusing an existing Compose project")
        network = self.docker(["network", "inspect", self.network], timeout=20, check=False, log_name="check isolated network is new")
        if network.returncode == 0:
            raise LabError("refusing an existing lab network")
        for volume in (self.data_vol, self.config_vol, self.guard_vol, self.dummy_data_vol, self.dummy_config_vol):
            probe = self.docker(["volume", "inspect", volume], timeout=20, check=False, log_name="docker volume inspect")
            if probe.returncode == 0:
                raise LabError("refusing to reuse an existing volume")
        for name in (self.canary_name, self.nomarker_name):
            probe = self.docker(["inspect", "--format", "{{.Id}}", name], timeout=20, check=False, log_name="docker inspect container id")
            if probe.returncode == 0:
                raise LabError("refusing to reuse an existing lab container name")
        self.record("fresh-resources", True)

    def compose_create(self) -> None:
        self.compose(
            ["create", "--no-build", "--pull", "never"],
            timeout=180,
            log_name="docker compose create --no-build",
        )
        self.compose_created = True
        for volume in (self.data_vol, self.config_vol, self.guard_vol):
            self.docker(["volume", "inspect", volume], timeout=20, log_name="docker volume inspect created")
            self.created_volumes.append(volume)
        self.record("compose-create", True, volumes=len(self.created_volumes))

    def helper(
        self,
        image: str,
        args: list[str],
        *,
        timeout: int,
        caps: list[str],
        mounts: list[str],
        entrypoint: str | None = None,
        user: str = "0:0",
        log_name: str,
        check: bool = True,
        input_text: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            *caps,
            "--security-opt",
            "no-new-privileges:true",
            "--user",
            user,
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,noexec,size=64m",
        ]
        if entrypoint:
            cmd.extend(["--entrypoint", entrypoint])
        for mount in mounts:
            cmd.extend(["-v", mount])
        cmd.append(image)
        cmd.extend(args)
        return self.docker(cmd, timeout=timeout, check=check, input_text=input_text, log_name=log_name)

    def seed_legacy_root_volumes(self) -> None:
        self.helper(
            HELPER_IMAGE,
            [
                "sh",
                "-c",
                "set -eu; "
                "cp -a /in-data/. /data/; "
                "cp -a /in-config/. /config/; "
                "chown -R 0:0 /data /config; "
                "find /data /config -type d -exec chmod 0700 {} +; "
                "find /data /config -type f -exec chmod 0600 {} +",
            ],
            timeout=120,
            caps=["--cap-add", "DAC_OVERRIDE", "--cap-add", "CHOWN", "--cap-add", "FOWNER"],
            mounts=[
                f"{self.directory / 'data'}:/in-data:ro",
                f"{self.directory / 'config'}:/in-config:ro",
                f"{self.data_vol}:/data",
                f"{self.config_vol}:/config",
            ],
            log_name="docker run helper seed legacy root volumes",
        )
        uid = self.helper(
            HELPER_IMAGE,
            ["stat", "-c", "%u", "/data"],
            timeout=30,
            caps=["--cap-add", "DAC_OVERRIDE"],
            mounts=[f"{self.data_vol}:/data:ro"],
            log_name="docker run helper stat data volume owner",
        ).stdout.strip()
        if uid != "0":
            raise LabError("legacy data volume is not root-owned before migration")
        self.record("legacy-root-volumes", True, data_uid=0)

    def hash_tree(self, mount: str, dest: str) -> dict[str, str]:
        completed = self.helper(
            HELPER_IMAGE,
            [
                "sh",
                "-c",
                f"set -eu; cd {dest}; find . -type f -exec sha256sum {{}} + | LC_ALL=C sort",
            ],
            timeout=60,
            caps=["--cap-add", "DAC_OVERRIDE"],
            mounts=[mount],
            log_name="docker run helper hash tree",
        )
        mapping: dict[str, str] = {}
        for line in completed.stdout.splitlines():
            digest, _, rel = line.partition("  ")
            if not digest or not rel:
                continue
            mapping[rel.removeprefix("./")] = digest
        if not mapping:
            raise LabError("hash tree produced no files")
        return mapping

    def container_id(self, service: str) -> str:
        completed = self.compose(
            ["ps", "-aq", service],
            timeout=30,
            log_name=f"docker compose ps {service}",
        )
        cid = completed.stdout.strip().splitlines()
        if not cid:
            raise LabError(f"compose service {service} has no container")
        return cid[0]

    def inspect_format(self, target: str, fmt: str) -> str:
        return self.docker(
            ["inspect", "--format", fmt, target],
            timeout=20,
            log_name="docker inspect formatted fields",
        ).stdout.strip()

    def container_logs(self, target: str) -> str:
        completed = self.docker(
            ["logs", "--tail", "80", target],
            timeout=20,
            check=False,
            log_name="docker logs tail",
        )
        return sanitize_text((completed.stdout or "") + (completed.stderr or ""))

    def wait_health(self, target: str, timeout: int = 120) -> None:
        deadline = time.time() + timeout
        last = ""
        while time.time() < deadline:
            last = self.inspect_format(target, "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}")
            if last == "healthy":
                return
            time.sleep(2)
        raise LabError(f"container did not become healthy: last={last}")

    def start_and_expect_root_volume_preflight_failure(self) -> None:
        self.compose(["up", "-d", "--no-build", "--pull", "never"], timeout=180, log_name="docker compose up")
        app = self.container_id("dns-worker")
        self.owned_containers.append(app)
        guard = self.container_id("egress-guard")
        self.owned_containers.append(guard)
        deadline = time.time() + 60
        status = ""
        logs = ""
        while time.time() < deadline:
            status = self.inspect_format(app, "{{.State.Status}}")
            logs = self.container_logs(app)
            if status in {"exited", "dead"} or "preflight" in logs or "offline migration" in logs:
                break
            time.sleep(2)
        health = self.inspect_format(app, "{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}")
        if health == "healthy":
            raise LabError("app became healthy on a legacy root-owned volume")
        expected = (
            "ownership is not UID/GID 10001",
            "not writable by UID 10001",
            "offline migration helper",
            "database file ownership is invalid",
            "JWT secret ownership is invalid",
        )
        if not any(token in logs for token in expected):
            raise LabError("app did not fail preflight on the legacy root-owned volume")
        if status not in {"exited", "dead", "created"} and self.inspect_format(app, "{{.State.Running}}") == "true":
            # restart is no; if still running without becoming healthy, stop it.
            pass
        self.compose(["stop", "dns-worker"], timeout=60, log_name="docker compose stop dns-worker")
        self.record("root-volume-preflight-fail", True, app_status=status, health=health)

    def migrate(self) -> None:
        backup_dir = str(self.directory / "backups")
        cmd = [
            str(MIGRATE_SCRIPT),
            "--project",
            self.project,
            "--backup-dir",
            backup_dir,
            "--image",
            self.app_image,
        ]
        if os.geteuid() != 0:
            sudo = shutil.which("sudo")
            if not sudo:
                raise LabError("offline migration requires root; sudo is not available")
            env_path = os.environ.get("PATH", "/usr/bin:/bin")
            prefix = [sudo, "-n", "env", f"PATH={env_path}"]
            docker_host = os.environ.get("DOCKER_HOST")
            if docker_host:
                prefix.append(f"DOCKER_HOST={docker_host}")
            docker_context = os.environ.get("DOCKER_CONTEXT")
            if docker_context:
                prefix.append(f"DOCKER_CONTEXT={docker_context}")
            cmd = prefix + cmd
        self.runner.run(cmd, timeout=600, log_name="migrate-volume-ownership.sh --project <lab> --backup-dir <lab>/backups --image <app>")
        self.record("migration", True)

    def latest_backup_set(self) -> Path:
        backups = sorted((self.directory / "backups").glob("dns-worker-offline-*"))
        if not backups:
            raise LabError("migration backup set is missing")
        return backups[-1]

    def verify_migration_integrity(self) -> None:
        backup = self.latest_backup_set()
        data_now = self.hash_tree(f"{self.data_vol}:/data:ro", "/data")
        config_now = self.hash_tree(f"{self.config_vol}:/config:ro", "/config")
        data_bak = self.hash_tree(f"{backup / 'data'}:/data:ro", "/data")
        config_bak = self.hash_tree(f"{backup / 'config'}:/config:ro", "/config")
        if data_now != data_bak:
            raise LabError("data volume content hash differs from the pre-migration backup")
        if config_now != config_bak:
            raise LabError("config volume content hash differs from the pre-migration backup")
        for required in (".jwt_secret", "dns_worker.sqlite", "snapshots/synthetic-encrypted.json"):
            if required not in data_now:
                raise LabError("expected data file is missing after migration")
            if data_now[required] != data_bak[required]:
                raise LabError("secret, database, or snapshot hash changed during migration")
        uid = self.helper(
            HELPER_IMAGE,
            ["stat", "-c", "%u:%g", "/data"],
            timeout=30,
            caps=["--cap-add", "DAC_OVERRIDE"],
            mounts=[f"{self.data_vol}:/data:ro"],
            log_name="docker run helper stat migrated owner",
        ).stdout.strip()
        if uid != "10001:10001":
            raise LabError("migrated data volume is not owned by UID/GID 10001")
        integrity = self.helper(
            self.app_image,
            [
                "-e",
                "import { Database } from 'bun:sqlite';import fs from 'node:fs';"
                "fs.mkdirSync('/tmp/integrity',{recursive:true});"
                "for(const n of ['dns_worker.sqlite','dns_worker.sqlite-wal','dns_worker.sqlite-shm']){"
                "try{fs.copyFileSync('/data/'+n,'/tmp/integrity/'+n)}catch(e){if(e.code!=='ENOENT')throw e;}}"
                "const db = new Database('/tmp/integrity/dns_worker.sqlite', { readonly: true });"
                "const row = db.query('PRAGMA integrity_check').get();"
                "const value = row && (row.integrity_check || Object.values(row)[0]);"
                "if (value !== 'ok') process.exit(2);"
                "const enc = db.query('SELECT COUNT(*) AS n FROM lab_encrypted_fixture').get();"
                "console.log(JSON.stringify({ok:true, encrypted_rows: enc.n}));"
                "db.close();",
            ],
            timeout=60,
            caps=["--cap-add", "DAC_OVERRIDE"],
            mounts=[f"{self.data_vol}:/data:ro"],
            entrypoint="/usr/local/bin/bun",
            user="0:0",
            log_name="docker run app image sqlite integrity",
        )
        payload = json.loads(integrity.stdout.strip().splitlines()[-1])
        if not payload.get("ok") or payload.get("encrypted_rows") != 1:
            raise LabError("SQLite integrity or encrypted fixture check failed")
        self.record(
            "migration-integrity",
            True,
            jwt_secret_hash=data_now[".jwt_secret"],
            snapshot_hash=data_now["snapshots/synthetic-encrypted.json"],
            sqlite_hash=data_now["dns_worker.sqlite"],
            encrypted_rows=1,
        )

    def proc_status(self, container: str) -> dict[str, str]:
        text = self.docker(
            ["exec", container, "cat", "/proc/1/status"],
            timeout=20,
            log_name="docker exec cat pid1 status",
        ).stdout
        parsed: dict[str, str] = {}
        for line in text.splitlines():
            if ":" not in line:
                continue
            key, _, rest = line.partition(":")
            parsed[key.strip()] = rest.strip()
        return parsed

    def assert_unprivileged(self, container: str, label: str) -> dict[str, str]:
        status = self.proc_status(container)
        uid = (status.get("Uid") or "").split()[0] if status.get("Uid") else ""
        if uid != "10001":
            raise LabError(f"{label} PID 1 is not UID 10001")
        if status.get("NoNewPrivs") != "1":
            raise LabError(f"{label} is missing no-new-privileges")
        for cap in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
            value = status.get(cap, "")
            if not value or set(value) - {"0"}:
                raise LabError(f"{label} capabilities are not fully dropped")
        return {"uid": uid, "nnp": status.get("NoNewPrivs", ""), "caps": "0"}

    def start_app_after_migration(self) -> None:
        self.compose(["up", "-d", "--no-build", "--pull", "never"], timeout=180, log_name="docker compose up after migration")
        app = self.container_id("dns-worker")
        guard = self.container_id("egress-guard")
        self.wait_health(guard, 90)
        self.wait_health(app, 120)
        guard_state = self.assert_unprivileged(guard, "guard")
        app_state = self.assert_unprivileged(app, "app")
        marker = self.docker(
            ["exec", guard, "cat", "/run/dns-worker-guard/ready.json"],
            timeout=20,
            log_name="docker exec read guard marker",
        ).stdout
        marker_json = json.loads(marker)
        if marker_json.get("schema") != 1 or marker_json.get("ready") is not True:
            raise LabError("guard marker is not ready")
        if not isinstance(marker_json.get("netns_inode"), int) or marker_json["netns_inode"] <= 0:
            raise LabError("guard marker netns inode is invalid")
        if marker_json.get("uid_after_drop") != 10001:
            raise LabError("guard marker uid_after_drop is not 10001")
        owner = self.docker(
            ["exec", guard, "stat", "-c", "%u:%a", "/run/dns-worker-guard/ready.json"],
            timeout=20,
            log_name="docker exec stat guard marker",
        ).stdout.strip()
        if owner != "0:444":
            raise LabError("guard marker ownership or mode is invalid")
        app_marker_inode = self.docker(
            ["exec", app, "stat", "-L", "-c", "%i", "/proc/self/ns/net"],
            timeout=20,
            log_name="docker exec app netns inode",
        ).stdout.strip()
        if str(marker_json.get("netns_inode")) != app_marker_inode:
            raise LabError("app netns does not match the guard marker")
        readonly = self.inspect_format(app, "{{.HostConfig.ReadonlyRootfs}}")
        nnp = self.inspect_format(app, "{{json .HostConfig.SecurityOpt}}")
        if readonly.lower() != "true":
            raise LabError("app root filesystem is not read-only")
        if "no-new-privileges:true" not in nnp:
            raise LabError("app is missing no-new-privileges")
        ports = self.inspect_format(app, "{{json .NetworkSettings.Ports}}")
        guard_ports = self.inspect_format(
            guard,
            "{{json .NetworkSettings.Ports}}",
        )
        published = self.inspect_format(
            guard,
            '{{(index (index .NetworkSettings.Ports "10080/tcp") 0).HostIp}}:{{(index (index .NetworkSettings.Ports "10080/tcp") 0).HostPort}}',
        )
        if published != f"127.0.0.1:{self.port}":
            raise LabError("lab HTTP port is not bound to host loopback")
        write_root = self.docker(
            ["exec", app, "/usr/local/bin/bun", "-e", "require('fs').writeFileSync('/dns-worker-ro-probe','x')"],
            timeout=20,
            check=False,
            log_name="docker exec app readonly root write probe",
        )
        if write_root.returncode == 0:
            raise LabError("app root filesystem accepted a write")
        write_config = self.docker(
            ["exec", app, "/usr/local/bin/bun", "-e", "require('fs').writeFileSync('/etc/dns-worker/ro-probe','x')"],
            timeout=20,
            check=False,
            log_name="docker exec app readonly config write probe",
        )
        if write_config.returncode == 0:
            raise LabError("app config mount accepted a write")
        self.record(
            "healthy-runtimes",
            True,
            guard=guard_state,
            app=app_state,
            marker_ready=True,
            readonly=True,
            published_loopback=True,
        )
        _ = ports

    def sql(self, spec: dict[str, Any]) -> dict[str, Any]:
        app = self.container_id("dns-worker")
        completed = self.docker(
            ["exec", "-i", app, "/usr/local/bin/bun", "-e", SQL_HELPER],
            timeout=30,
            input_text=json.dumps(spec),
            log_name="docker exec bun sqlite op",
        )
        return json.loads(completed.stdout.strip().splitlines()[-1])

    def log_count(self) -> int:
        payload = self.sql({"op": "count_logs"})
        count = payload.get("count")
        if not isinstance(count, int):
            raise LabError("log count query failed")
        return count

    def wait_log_increase(self, before: int, timeout: int = 20) -> int:
        deadline = time.time() + timeout
        current = before
        while time.time() < deadline:
            current = self.log_count()
            if current > before:
                return current
            time.sleep(1)
        raise LabError("query log count did not increase")

    def host_connect(self, host: str, port: int, timeout: float = 2.0) -> bool:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((host, port))
            return True
        except OSError:
            return False
        finally:
            sock.close()

    def start_canary(self) -> None:
        self.docker(
            [
                "run",
                "-d",
                "--name",
                self.canary_name,
                "--network",
                self.network,
                "--ip",
                CANARY_IP,
                "--user",
                "10001:10001",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--tmpfs",
                "/tmp:rw,nosuid,nodev,noexec,size=16m",
                "--label",
                "dns-worker.security.lab=true",
                "--entrypoint",
                "/usr/local/bin/bun",
                self.app_image,
                "-e",
                CANARY_CODE,
            ],
            timeout=60,
            log_name="docker run nonroot canary on lab bridge",
        )
        self.owned_containers.append(self.canary_name)
        deadline = time.time() + 20
        while time.time() < deadline:
            running = self.inspect_format(self.canary_name, "{{.State.Running}}")
            if running == "true":
                break
            time.sleep(0.5)
        else:
            raise LabError("canary did not start")
        canary_state = self.assert_unprivileged(self.canary_name, "canary")
        published = self.inspect_format(self.canary_name, "{{json .HostConfig.PortBindings}}")
        if published not in {"{}", "null"}:
            raise LabError("canary must not publish host ports")
        if self.host_connect("127.0.0.1", CANARY_PORT):
            raise LabError("canary port is reachable on host loopback")
        host_bridge = self.host_connect(CANARY_IP, CANARY_PORT, timeout=3.0)
        helper_ok = False
        if not host_bridge:
            helper = self.docker(
                [
                    "run",
                    "--rm",
                    "--network",
                    self.network,
                    "--user",
                    "10001:10001",
                    "--read-only",
                    "--cap-drop",
                    "ALL",
                    "--security-opt",
                    "no-new-privileges:true",
                    "--entrypoint",
                    "/usr/local/bin/bun",
                    self.app_image,
                    "-e",
                    "const r=await fetch('http://172.30.53.3:18443'); if(!r.ok) process.exit(2); console.log('canary-ok');",
                ],
                timeout=30,
                log_name="docker run same-bridge canary positive control",
            )
            helper_ok = "canary-ok" in helper.stdout
            if not helper_ok:
                raise LabError("positive canary control failed")
        else:
            helper_ok = True
        self.record(
            "canary",
            True,
            canary=canary_state,
            host_loopback_unpublished=True,
            positive_control=True,
            host_bridge_reachable=host_bridge,
            helper_control=helper_ok,
        )

    def run_egress(self) -> None:
        app = self.container_id("dns-worker")
        completed = self.docker(
            ["exec", "--user", "10001:10001", app, "/usr/local/bin/bun", "/lab/lab-egress.mjs"],
            timeout=60,
            log_name="docker exec bun lab-egress.mjs",
        )
        payload = json.loads(completed.stdout)
        if payload.get("pass") is not True:
            raise LabError("egress probe failed")
        if payload.get("application_url_validation_used") is not False:
            raise LabError("egress probe unexpectedly used the application URL guard")
        probes = []
        for row in payload.get("probes") or []:
            probes.append(
                {
                    "host": row.get("host"),
                    "port": row.get("port"),
                    "connected": row.get("connected"),
                    "reason": row.get("reason"),
                    "ms": row.get("ms"),
                }
            )
        sanitized = {
            "pass": True,
            "bootstrap_resolution": payload.get("bootstrap_resolution"),
            "application_url_validation_used": False,
            "probes": probes,
        }
        (self.directory / "results" / "egress.json").write_text(json.dumps(sanitized, indent=2) + "\n", encoding="utf-8")
        self.record("egress", True, probes=len(probes))

    def run_probes(self, phase: str) -> dict[str, Any]:
        completed = self.runner.run(
            [
                sys.executable,
                str(PROBES_SCRIPT),
                "--fixture",
                str(self.directory / "client.json"),
                "--port",
                str(self.port),
                "--phase",
                phase,
            ],
            timeout=90,
            log_name=f"lab-probes.py --phase {phase}",
        )
        payload = json.loads(completed.stdout)
        if payload.get("pass") is not True:
            raise LabError(f"HTTP probes failed for phase {phase}")
        out = self.directory / "results" / f"probes-{phase}.json"
        out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return payload

    def raw_doh(self) -> int:
        import http.client

        client = json.loads((self.directory / "client.json").read_text(encoding="utf-8"))
        token = client["apToken"]
        query = client["queries"]["block"]
        path = f"/{token}?dns={query}"
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            conn.request(
                "GET",
                path,
                headers={
                    "Host": "dns.example.com",
                    "X-Forwarded-Proto": "https",
                    "X-Http-Version": "2",
                },
            )
            response = conn.getresponse()
            status = response.status
            response.read()
            return status
        finally:
            conn.close()
            client.clear()

    def http_and_revoke_flow(self) -> None:
        before = self.log_count()
        active = self.run_probes("active")
        after_active = self.wait_log_increase(before)
        cache_before = after_active
        repeat_status = self.raw_doh()
        if repeat_status != 200:
            raise LabError("cache-hit control query did not return 200")
        after_cache = self.wait_log_increase(cache_before)
        self.sql({"op": "revoke_ap"})
        revoked_ap = self.run_probes("revoked-ap")
        self.sql({"op": "restore_ap", "token": self.fixture_token})
        restored = self.raw_doh()
        if restored != 200:
            raise LabError("restored access point did not return 200")
        self.sql({"op": "delete_sessions"})
        revoked_session = self.run_probes("revoked-session")
        self.record(
            "http-revoke",
            True,
            active_checks=len(active.get("checks") or []),
            logs_before=before,
            logs_after_active=after_active,
            logs_after_cache_hit=after_cache,
            revoked_ap_checks=len(revoked_ap.get("checks") or []),
            restored_status=restored,
            revoked_session_checks=len(revoked_session.get("checks") or []),
        )

    def db_error_last(self) -> None:
        self.sql({"op": "drop_access_points"})
        status = self.raw_doh()
        if status != 503:
            raise LabError(f"valid token after access_points drop expected 503, got {status}")
        (self.directory / "results" / "db-error.json").write_text(
            json.dumps({"pass": True, "status": status}, indent=2) + "\n",
            encoding="utf-8",
        )
        self.record("db-error-503", True, status=status)

    def negative_without_marker(self) -> None:
        self.docker(["volume", "create", self.dummy_data_vol], timeout=20, log_name="docker volume create dummy data")
        self.docker(["volume", "create", self.dummy_config_vol], timeout=20, log_name="docker volume create dummy config")
        self.created_volumes.extend([self.dummy_data_vol, self.dummy_config_vol])
        self.helper(
            HELPER_IMAGE,
            [
                "sh",
                "-c",
                "set -eu; mkdir -p /data /config; chown 10001:10001 /data /config; chmod 0700 /data /config",
            ],
            timeout=30,
            caps=["--cap-add", "DAC_OVERRIDE", "--cap-add", "CHOWN", "--cap-add", "FOWNER"],
            mounts=[f"{self.dummy_data_vol}:/data", f"{self.dummy_config_vol}:/config"],
            log_name="docker run helper prepare dummy volumes",
        )
        completed = self.docker(
            [
                "run",
                "--name",
                self.nomarker_name,
                "--user",
                "10001:10001",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--tmpfs",
                "/tmp:rw,nosuid,nodev,noexec,size=64m",
                "--env-file",
                str(self.directory / "private.env"),
                "-e",
                "DNS_WORKER_CONTAINER=true",
                "-e",
                "SERVERFULL_HTTP_PORT=10080",
                "-v",
                f"{self.dummy_data_vol}:/var/lib/dns-worker",
                "-v",
                f"{self.dummy_config_vol}:/etc/dns-worker:ro",
                self.app_image,
            ],
            timeout=40,
            check=False,
            log_name="docker run app without guard marker",
        )
        self.owned_containers.append(self.nomarker_name)
        logs = sanitize_text((completed.stdout or "") + (completed.stderr or "") + self.container_logs(self.nomarker_name))
        if completed.returncode == 0:
            raise LabError("app started without a guard marker")
        if "preflight" not in logs and "attestation" not in logs and "marker" not in logs:
            raise LabError("missing-marker run did not fail closed in preflight")
        running = self.inspect_format(self.nomarker_name, "{{.State.Running}}")
        if running == "true":
            raise LabError("app without marker is still running")
        self.record("negative-no-marker", True, exit=completed.returncode)

    def cleanup(self) -> None:
        if self.cleanup_done:
            return
        self.cleanup_done = True
        if not self.compose_created and not self.created_volumes and not self.owned_containers:
            self.results["cleanup"] = {"pass": True, "skipped": True}
            return
        errors: list[str] = []
        for name in (self.canary_name, self.nomarker_name):
            try:
                self.docker(["rm", "-f", name], timeout=30, check=False, log_name="docker rm owned lab container")
            except Exception as exc:  # noqa: BLE001
                errors.append(sanitize_text(str(exc)))
        if self.compose_created:
            try:
                self.compose(
                    ["down", "--volumes", "--remove-orphans", "--timeout", "20"],
                    timeout=90,
                    check=False,
                    log_name="docker compose down owned project volumes",
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(sanitize_text(str(exc)))
        for volume in list(self.created_volumes):
            probe = self.docker(["volume", "inspect", volume], timeout=20, check=False, log_name="docker volume inspect leftover")
            if probe.returncode == 0:
                removed = self.docker(["volume", "rm", "-f", volume], timeout=30, check=False, log_name="docker volume rm owned lab volume")
                if removed.returncode != 0:
                    errors.append(f"failed to remove owned volume {volume}")
        leftover = []
        for volume in (self.data_vol, self.config_vol, self.guard_vol, self.dummy_data_vol, self.dummy_config_vol):
            probe = self.docker(["volume", "inspect", volume], timeout=20, check=False, log_name="docker volume inspect after cleanup")
            if probe.returncode == 0 and volume in self.created_volumes:
                leftover.append(volume)
        if leftover:
            errors.append("owned volumes remain after cleanup")
        self.results["cleanup"] = {"pass": not errors, "errors": errors}
        if errors:
            self.runner.log("cleanup completed with errors")
        else:
            self.runner.log("cleanup completed for owned lab resources")

    def run(self) -> int:
        require_linux()
        self.ensure_tools()
        self.assert_fresh_resources()
        self.create_fixture()
        self.write_lab_files()
        self.build_images()
        self.compose_create()
        self.seed_legacy_root_volumes()
        self.start_and_expect_root_volume_preflight_failure()
        self.migrate()
        self.verify_migration_integrity()
        self.start_app_after_migration()
        self.start_canary()
        self.run_egress()
        self.http_and_revoke_flow()
        self.db_error_last()
        self.negative_without_marker()
        self.results["pass"] = True
        self.write_results()
        self.runner.log("isolated lab passed")
        return 0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    lab: IsolatedLab | None = None
    try:
        lab = IsolatedLab(args)
        return lab.run()
    except LabError as exc:
        message = sanitize_text(str(exc) or exc.__class__.__name__)
        print(f"isolated lab failed: {message}", file=sys.stderr)
        if lab is not None:
            lab.results["pass"] = False
            lab.results["error"] = message
            try:
                if lab.created_directory:
                    lab.write_results()
            except Exception:
                pass
        return 1
    except Exception as exc:  # noqa: BLE001
        message = sanitize_text(str(exc) or exc.__class__.__name__)
        print(f"isolated lab failed: {message}", file=sys.stderr)
        traceback.print_exc()
        if lab is not None:
            lab.results["pass"] = False
            lab.results["error"] = message
            try:
                if lab.created_directory:
                    lab.write_results()
            except Exception:
                pass
        return 1
    finally:
        if lab is not None:
            try:
                lab.cleanup()
                if lab.created_directory:
                    lab.write_results()
            except Exception as exc:  # noqa: BLE001
                print(f"cleanup failed: {sanitize_text(str(exc))}", file=sys.stderr)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    sys.exit(main())
