#!/usr/bin/env python3
"""Register Psi as the current user's handler for a custom OAuth redirect scheme."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from urllib.parse import urlsplit


DESKTOP_ID = "psi-plus-oauth-handler.desktop"
RESERVED_SCHEMES = {"file", "http", "https", "mailto", "xmpp"}


def parse_scheme(redirect_uri):
    try:
        uri = urlsplit(redirect_uri)
    except ValueError as error:
        raise ValueError("Enter a valid custom-scheme redirect URI.") from error
    scheme = uri.scheme.lower()
    if (
        not re.fullmatch(r"[a-z][a-z0-9+.-]*", scheme)
        or scheme in RESERVED_SCHEMES
        or not (uri.netloc or uri.path)
        or uri.username is not None
        or uri.password is not None
        or "?" in redirect_uri
        or "#" in redirect_uri
    ):
        raise ValueError("Enter a valid custom-scheme redirect URI without a query or fragment.")
    return scheme


def desktop_exec_path(executable):
    return executable.replace("\\", "\\\\").replace('"', '\\"').replace("`", "\\`").replace("$", "\\$")


def remove_handler_from_mimeapps(path, mime_type):
    if not path.exists():
        return

    lines = path.read_text(encoding="utf-8").splitlines()
    section = ""
    result = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1]
        if section in {"Default Applications", "Added Associations"} and "=" in line:
            key, value = line.split("=", 1)
            if key.strip() == mime_type:
                applications = [item for item in value.split(";") if item and item != DESKTOP_ID]
                if len(applications) != len([item for item in value.split(";") if item]):
                    if applications:
                        result.append(f"{key}={';'.join(applications)};")
                    continue
        result.append(line)

    path.write_text("\n".join(result) + ("\n" if result else ""), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(
        description="Register a custom IAM callback URI scheme for Psi in your desktop environment."
    )
    parser.add_argument("redirect_uri", help="The callback URI saved in Psi's Advanced Options")
    parser.add_argument(
        "--executable",
        help="Psi executable path (default: psi-plus from PATH, then psi from PATH)",
    )
    args = parser.parse_args()

    try:
        scheme = parse_scheme(args.redirect_uri)
    except ValueError as error:
        parser.error(str(error))

    executable = args.executable or shutil.which("psi-plus") or shutil.which("psi")
    if not executable or not Path(executable).is_file():
        parser.error("Cannot find Psi. Add it to PATH or pass --executable /path/to/psi-plus.")
    executable = str(Path(executable).resolve())
    xdg_mime = shutil.which("xdg-mime")
    if not xdg_mime:
        parser.error("xdg-mime is required to register this handler.")

    config_dir = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    data_dir = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share"))
    applications_dir = data_dir / "applications"
    applications_dir.mkdir(parents=True, exist_ok=True)
    config_dir.mkdir(parents=True, exist_ok=True)

    state_file = config_dir / "psi-plus" / "oauth-handler-scheme"
    old_scheme = state_file.read_text(encoding="utf-8").strip().lower() if state_file.exists() else ""
    if not re.fullmatch(r"[a-z][a-z0-9+.-]*", old_scheme) or old_scheme in RESERVED_SCHEMES:
        old_scheme = ""

    desktop_file = applications_dir / DESKTOP_ID
    desktop_file.write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Psi OAuth callback handler\n"
        f'Exec="{desktop_exec_path(executable)}" %u\n'
        "Terminal=false\n"
        f"MimeType=x-scheme-handler/{scheme};\n",
        encoding="utf-8",
    )
    desktop_file.chmod(0o644)

    update_database = shutil.which("update-desktop-database")
    if update_database:
        subprocess.run([update_database, str(applications_dir)], check=True)
    subprocess.run([xdg_mime, "default", DESKTOP_ID, f"x-scheme-handler/{scheme}"], check=True)

    if old_scheme and old_scheme != scheme:
        mime_type = f"x-scheme-handler/{old_scheme}"
        for mimeapps in {
            config_dir / "mimeapps.list",
            applications_dir / "mimeapps.list",
        }:
            remove_handler_from_mimeapps(mimeapps, mime_type)

    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(f"{scheme}\n", encoding="utf-8")
    print(f"Registered {scheme}:// with Psi for this user.")
    if old_scheme and old_scheme != scheme:
        print(f"Removed the previous Psi handler association for {old_scheme}://.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"Failed to register the OAuth callback handler: {error}", file=sys.stderr)
        sys.exit(1)
