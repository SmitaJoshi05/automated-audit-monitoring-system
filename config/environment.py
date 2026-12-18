"""Load only service-specific keys from a private dotenv file, never execute it."""
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DB_KEYS = ("DB_HOST", "DB_PORT", "DB_USER", "DB_PASSWORD", "DB_NAME", "DB_SSL_CA")
SENSOR_KEYS = ("AIMMS_API_BASE", "AIMMS_PORT", "AIMMS_AGENT_TOKEN", "AIMMS_IGNORED_IPS", "AIMMS_MONITORED_PORTS", "AIMMS_CAPTURE_INTERFACE")

def resolve_project_path(value):
    return (ROOT / value).resolve()

def load_environment(keys, env=None, file=None):
    from dotenv import dotenv_values
    env = os.environ if env is None else env
    explicit = file or env.get("AIMMS_ENV_FILE")
    selected = resolve_project_path(explicit or ".env")
    if not selected.exists():
        if explicit:
            raise ValueError("Configured environment file does not exist")
        return env
    if not selected.is_file():
        raise ValueError("Environment path is not a regular file")
    if os.name != "nt" and selected.stat().st_mode & 0o077:
        raise ValueError("Environment file must be private (chmod 600)")
    values = dotenv_values(selected, interpolate=False, encoding="utf-8")
    for key in keys:
        if key not in env and values.get(key) is not None:
            env[key] = values[key]
    return env

def parse_port(value, name, fallback):
    raw = str(fallback) if value is None else value
    if not re.fullmatch(r"[0-9]{1,5}", raw) or not 1 <= int(raw) <= 65535:
        raise ValueError("Invalid " + name)
    return int(raw)

def database_settings(env=None):
    env = os.environ if env is None else env
    for key in ("DB_HOST", "DB_NAME", "DB_USER", "DB_PASSWORD"):
        if not env.get(key):
            raise ValueError("Missing database configuration: " + key)
    if not re.fullmatch(r"[A-Za-z0-9_]{1,64}", env["DB_NAME"]):
        raise ValueError("Invalid DB_NAME")
    if env["DB_USER"].lower() == "root":
        raise ValueError("Use a restricted application database account")
    if re.match(r"(?i)^(replace_with_|placeholder)", env["DB_PASSWORD"]):
        raise ValueError("Replace the example database password")
    ca = env.get("DB_SSL_CA")
    if env["DB_HOST"] not in ("localhost", "127.0.0.1", "::1") and not ca:
        raise ValueError("Remote database requires DB_SSL_CA")
    if ca and not resolve_project_path(ca).is_file():
        raise ValueError("Invalid DB_SSL_CA path")
    return dict(host=env["DB_HOST"], port=parse_port(env.get("DB_PORT"), "DB_PORT", 3306),
                user=env["DB_USER"], password=env["DB_PASSWORD"], database=env["DB_NAME"],
                connection_timeout=5, **({"ssl_ca":str(resolve_project_path(ca)), "ssl_verify_cert":True,
                                          "ssl_verify_identity":True} if ca else {}))
