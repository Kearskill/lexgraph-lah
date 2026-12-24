"""
Static Security-Invariant Validator for Hardened Docker & Compose Configuration.

Runs Docker-free in CI and local `pytest` to enforce network isolation (`internal: true`
DB network), zero host-bound DB ports, `cap_drop: ["ALL"]`, `no-new-privileges:true`,
read-only rootfs, non-root `UID 10001`, resource/log bounds, fail-fast secret syntax,
and hardened multi-stage `Dockerfile` practices.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from datetime import date
from pathlib import Path
from typing import Any

import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent

REQUIRED_FAIL_FAST_VARS: tuple[str, ...] = (
    "POSTGRES_PASSWORD",
    "NEO4J_AUTH",
    "LEXGRAPH_API_KEYS",
    "JWT_SECRET",
    "LEXGRAPH_ATTESTATION_SEED",
)

# Python driver that each selectable database backend imports at startup.
BACKEND_DRIVERS: dict[str, str] = {
    "postgres": "psycopg",
    "neo4j": "neo4j",
    "redis": "redis",
}

FORBIDDEN_DEFAULT_SECRET_TOKENS: tuple[str, ...] = (
    "lexgraph-dev-password",
    "change-me",
    "changeme",
    "secret123",
    "admin123",
)


def _as_list(val: Any) -> list[str]:
    if isinstance(val, list):
        return [str(v) for v in val]
    if isinstance(val, dict):
        return [str(k) for k in val]
    return []


def validate_compose_dict(
    compose_data: dict[str, Any], *, raw_text: str = ""
) -> list[str]:
    """Validates parsed `docker-compose.prod.yml` data against hardening invariants."""
    errors: list[str] = []

    networks = compose_data.get("networks")
    if not isinstance(networks, dict):
        return ["Compose file must define a top-level 'networks' mapping."]

    db_net = networks.get("db_net")
    if not isinstance(db_net, dict) or db_net.get("internal") is not True:
        errors.append("Network 'db_net' must set `internal: true`.")

    if "edge_net" not in networks:
        errors.append("Network 'edge_net' must be defined.")

    services = compose_data.get("services")
    if not isinstance(services, dict):
        return [*errors, "Compose file must define a top-level 'services' mapping."]

    for db_svc in ("postgres", "neo4j"):
        if db_svc not in services:
            errors.append(f"Required DB service '{db_svc}' missing from compose.")
            continue
        svc = services[db_svc]
        if "ports" in svc:
            errors.append(f"DB service '{db_svc}' must NOT bind host 'ports'.")
        svc_nets = _as_list(svc.get("networks"))
        if svc_nets != ["db_net"]:
            errors.append(
                f"DB service '{db_svc}' must attach strictly to ['db_net'], got {svc_nets!r}."
            )

    pg_hc = str((services.get("postgres") or {}).get("healthcheck") or "")
    if "pg_isready" not in pg_hc:
        errors.append("Service 'postgres' healthcheck must use `pg_isready`.")

    neo_hc = str((services.get("neo4j") or {}).get("healthcheck") or "")
    if "cypher-shell" not in neo_hc:
        errors.append("Service 'neo4j' healthcheck must use `cypher-shell`.")

    api = services.get("lexgraph-api")
    if not isinstance(api, dict):
        errors.append("Service 'lexgraph-api' missing from compose.")
    else:
        if api.get("user") != "10001:10001":
            errors.append("Service 'lexgraph-api' must set `user: '10001:10001'`.")
        if api.get("read_only") is not True:
            errors.append("Service 'lexgraph-api' must set `read_only: true`.")
        tmpfs_entries = _as_list(api.get("tmpfs"))
        if not any(entry.startswith("/tmp") for entry in tmpfs_entries):
            errors.append("Service 'lexgraph-api' must mount `/tmp` via `tmpfs`.")
        deps = api.get("depends_on")
        if not isinstance(deps, dict):
            errors.append("Service 'lexgraph-api' must define `depends_on`.")
        else:
            for dep_name in ("postgres", "neo4j"):
                dep_cfg = deps.get(dep_name)
                if (
                    not isinstance(dep_cfg, dict)
                    or dep_cfg.get("condition") != "service_healthy"
                ):
                    errors.append(
                        f"Service 'lexgraph-api' depends_on.{dep_name} must require `condition: service_healthy`."
                    )

    for svc_name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        cap_drop = _as_list(svc.get("cap_drop"))
        if "ALL" not in cap_drop:
            errors.append(f"Service '{svc_name}' must set `cap_drop: ['ALL']`.")
        sec_opt = _as_list(svc.get("security_opt"))
        if "no-new-privileges:true" not in sec_opt:
            errors.append(
                f"Service '{svc_name}' must set `security_opt: ['no-new-privileges:true']`."
            )
        limits = ((svc.get("deploy") or {}).get("resources") or {}).get("limits") or {}
        if (
            not isinstance(limits, dict)
            or "cpus" not in limits
            or "memory" not in limits
        ):
            errors.append(
                f"Service '{svc_name}' must set `deploy.resources.limits` (`cpus` & `memory`)."
            )
        logging_cfg = svc.get("logging") or {}
        log_opts = (
            logging_cfg.get("options") if isinstance(logging_cfg, dict) else {}
        ) or {}
        if (
            not isinstance(logging_cfg, dict)
            or logging_cfg.get("driver") != "json-file"
            or "max-size" not in log_opts
            or "max-file" not in log_opts
        ):
            errors.append(
                f"Service '{svc_name}' must configure json-file log rotation (`max-size`, `max-file`)."
            )

    if raw_text:
        for var_name in REQUIRED_FAIL_FAST_VARS:
            if f"${{{var_name}:?" not in raw_text:
                errors.append(
                    f"Required secret `${{{var_name}:?...}}` missing fail-fast `:?` validation."
                )
        low_raw = raw_text.lower()
        for bad_tok in FORBIDDEN_DEFAULT_SECRET_TOKENS:
            if bad_tok in low_raw:
                errors.append(
                    f"Forbidden default/weak secret token '{bad_tok}' found in compose."
                )

    return errors


def validate_dockerfile_text(dockerfile_text: str) -> list[str]:
    """Validates `Dockerfile` multi-stage build, pinned tags, UID 10001, and HEALTHCHECK."""
    errors: list[str] = []
    from_lines = [
        line.strip()
        for line in dockerfile_text.splitlines()
        if line.strip().upper().startswith("FROM ")
    ]
    if len(from_lines) < 2:
        errors.append("Dockerfile must use a multi-stage build (>= 2 FROM clauses).")
    for line in from_lines:
        image_ref = line.split()[1]
        if ":latest" in image_ref.lower() or ":" not in image_ref:
            errors.append(
                f"Dockerfile image must be version-pinned (not :latest): {line}"
            )

    if "uv sync --frozen --no-dev" not in dockerfile_text:
        errors.append("Dockerfile builder stage must run `uv sync --frozen --no-dev`.")

    if not re.search(r"^\s*USER\s+10001(?::10001)?\s*$", dockerfile_text, re.MULTILINE):
        errors.append(
            "Dockerfile must switch to explicit unprivileged `USER 10001:10001`."
        )

    if "HEALTHCHECK " not in dockerfile_text or "/health" not in dockerfile_text:
        errors.append("Dockerfile must define a `HEALTHCHECK` probing `/health`.")

    if 'CMD ["uvicorn"' not in dockerfile_text:
        errors.append(
            "Dockerfile must use exec-form CMD starting `uvicorn` for clean SIGTERM."
        )

    return errors


def validate_env_example_text(env_text: str) -> list[str]:
    """Ensures `.env.prod.example` declares required keys without hardcoded passwords."""
    errors: list[str] = []
    defined: dict[str, str] = {}
    for line in env_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        defined[key.strip()] = val.strip()

    for req_key in REQUIRED_FAIL_FAST_VARS:
        if req_key not in defined:
            errors.append(f".env.prod.example must declare `{req_key}=`.")
        elif defined[req_key]:
            errors.append(
                f".env.prod.example must leave secret `{req_key}` empty (no hardcoded defaults)."
            )

    low_text = env_text.lower()
    for bad_tok in FORBIDDEN_DEFAULT_SECRET_TOKENS:
        if bad_tok in low_text:
            errors.append(
                f"Forbidden default/weak secret token '{bad_tok}' found in .env.prod.example."
            )
    comm_val = defined.get("CYBERCRIMES_BILL_2026_COMMENCEMENT_DATE", "")
    if comm_val:
        try:
            date.fromisoformat(comm_val)
        except ValueError:
            errors.append(
                f"CYBERCRIMES_BILL_2026_COMMENCEMENT_DATE='{comm_val}' must be ISO YYYY-MM-DD."
            )
    ob_backend = defined.get("OBLIGATION_STORE_BACKEND", "")
    if ob_backend not in {"memory", "sqlite", "postgres"}:
        errors.append(
            ".env.prod.example must set `OBLIGATION_STORE_BACKEND` to memory|sqlite|postgres."
        )
    if defined.get("OBLIGATION_POSTGRES_DSN", ""):
        errors.append(
            ".env.prod.example must leave `OBLIGATION_POSTGRES_DSN` empty (no hardcoded credentials)."
        )
    return errors


def validate_pyproject_and_dockerfile_extras(
    pyproject_text: str, dockerfile_text: str
) -> list[str]:
    """Ensures cryptography is explicit and enterprise DB extras match Dockerfile."""
    errors: list[str] = []
    if '"cryptography' not in pyproject_text and "'cryptography" not in pyproject_text:
        errors.append(
            "pyproject.toml must explicitly declare `cryptography` in [project].dependencies."
        )
    if "[project.optional-dependencies]" not in pyproject_text:
        errors.append(
            "pyproject.toml must define [project.optional-dependencies] for DB drivers."
        )
    for extra in ("postgres", "neo4j", "redis", "enterprise"):
        if not re.search(rf"^\s*{extra}\s*=", pyproject_text, re.MULTILINE):
            errors.append(
                f"pyproject.toml missing optional-dependencies extra `{extra}`."
            )
    if "INSTALL_EXTRAS" not in dockerfile_text and "--extra" not in dockerfile_text:
        errors.append(
            "Dockerfile builder stage must expose `ARG INSTALL_EXTRAS` or `--extra` support."
        )
    return errors


def validate_compose_backend_drivers(
    compose_data: dict[str, Any], pyproject_text: str
) -> list[str]:
    """Ensures the API image installs a driver for every database backend it selects."""
    api = (compose_data.get("services") or {}).get("lexgraph-api") or {}
    build = api.get("build")
    build_args = (build.get("args") if isinstance(build, dict) else None) or {}
    install_extras = str(build_args.get("INSTALL_EXTRAS") or "")

    extras = (
        tomllib.loads(pyproject_text)
        .get("project", {})
        .get("optional-dependencies", {})
    )
    requested = (
        list(extras)
        if "--all-extras" in install_extras
        else re.findall(r"--extra[ =](\S+)", install_extras)
    )
    installed = {
        re.split(r"[^A-Za-z0-9._-]", requirement.strip(), maxsplit=1)[0]
        for extra in requested
        for requirement in extras.get(extra, [])
    }

    environment = api.get("environment") or {}
    selected = {
        "postgres" if str(value).startswith("postgresql://") else str(value)
        for value in environment.values()
    }
    return [
        f"Service 'lexgraph-api' selects the '{backend}' backend but its image does "
        f"not install `{driver}`: pass the matching `--extra` in build.args.INSTALL_EXTRAS."
        for backend, driver in BACKEND_DRIVERS.items()
        if backend in selected and driver not in installed
    ]


def validate_prod_config(root_dir: Path | None = None) -> list[str]:
    """Runs all static production configuration invariant checks against `root_dir`."""
    base = root_dir or ROOT_DIR
    errors: list[str] = []

    compose_path = base / "docker-compose.prod.yml"
    dockerfile_path = base / "Dockerfile"
    env_prod_path = base / ".env.prod.example"
    pyproject_path = base / "pyproject.toml"

    if not compose_path.is_file():
        errors.append(f"Missing {compose_path}")
    else:
        raw_compose = compose_path.read_text(encoding="utf-8")
        parsed_compose = yaml.safe_load(raw_compose) or {}
        if not isinstance(parsed_compose, dict):
            errors.append("docker-compose.prod.yml did not parse to a YAML mapping.")
        else:
            errors.extend(validate_compose_dict(parsed_compose, raw_text=raw_compose))
            if pyproject_path.is_file():
                errors.extend(
                    validate_compose_backend_drivers(
                        parsed_compose, pyproject_path.read_text(encoding="utf-8")
                    )
                )

    if not dockerfile_path.is_file():
        errors.append(f"Missing {dockerfile_path}")
    else:
        errors.extend(
            validate_dockerfile_text(dockerfile_path.read_text(encoding="utf-8"))
        )

    if not env_prod_path.is_file():
        errors.append(f"Missing {env_prod_path}")
    else:
        errors.extend(
            validate_env_example_text(env_prod_path.read_text(encoding="utf-8"))
        )

    if pyproject_path.is_file() and dockerfile_path.is_file():
        errors.extend(
            validate_pyproject_and_dockerfile_extras(
                pyproject_path.read_text(encoding="utf-8"),
                dockerfile_path.read_text(encoding="utf-8"),
            )
        )
    elif not pyproject_path.is_file():
        errors.append(f"Missing {pyproject_path}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate LexGraph production Docker & Compose security invariants."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT_DIR,
        help="Repository root directory to validate.",
    )
    args = parser.parse_args(argv)

    violations = validate_prod_config(args.root)
    if violations:
        print("PRODUCTION CONFIG SECURITY VALIDATION FAILED:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1

    print(
        "PASS: Dockerfile, docker-compose.prod.yml, and .env.prod.example satisfy all hardening invariants."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
