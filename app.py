from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET
from typing import Any

from flask import Flask, jsonify, render_template

app = Flask(__name__)

# Replace this with your professor's approved lab target before submitting.
APPROVED_TARGET = "172.16.50.10"
SCAN_COMMAND = [
    "nmap",
    "-Pn",
    "-sV",
    "--version-light",
    "--top-ports",
    "25",
    "--max-retries",
    "2",
    "--host-timeout",
    "30s",
    "-oX",
    "-",
    APPROVED_TARGET,
]

SERVICE_NOTES = {
    "ssh": "Remote administration service. Review account and credential hygiene.",
    "http": "Web service detected. Review exposed pages and default content.",
    "https": "Encrypted web service detected. Review certificates and exposed apps.",
    "ftp": "File transfer service detected. Confirm anonymous access is disabled unless required in lab.",
    "smtp": "Mail service detected. Review relay configuration and exposure.",
    "mysql": "Database service detected. Verify network exposure is intentional.",
    "microsoft-ds": "SMB service detected. Review file sharing exposure and patch level.",
    "netbios-ssn": "Legacy Windows file sharing component detected. Limit exposure where possible.",
}


def parse_nmap_xml(xml_text: str) -> list[dict[str, Any]]:
    root = ET.fromstring(xml_text)
    results: list[dict[str, Any]] = []

    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.attrib.get("state") != "up":
            continue

        ports = host.find("ports")
        if ports is None:
            continue

        for port in ports.findall("port"):
            state = port.find("state")
            if state is None or state.attrib.get("state") != "open":
                continue

            service = port.find("service")
            service_name = service.attrib.get("name", "unknown") if service is not None else "unknown"
            product = service.attrib.get("product", "") if service is not None else ""
            version = service.attrib.get("version", "") if service is not None else ""
            extra = service.attrib.get("extrainfo", "") if service is not None else ""

            version_bits = [part for part in [product, version, extra] if part]
            version_text = " | ".join(version_bits)

            results.append(
                {
                    "port": port.attrib.get("portid", "?"),
                    "protocol": port.attrib.get("protocol", "tcp"),
                    "service": service_name,
                    "version": version_text or "Version details not identified",
                    "note": SERVICE_NOTES.get(service_name, "Review whether this exposed service is expected for the approved lab host."),
                }
            )

    return results


def build_assistant_summary(open_ports: list[dict[str, Any]]) -> str:
    if not open_ports:
        return (
            "No open ports were identified in this light scan. That can mean the host is filtered, down, or simply not "
            "exposing any of the top scanned TCP ports."
        )

    services = ", ".join(sorted({entry["service"] for entry in open_ports}))
    port_list = ", ".join(f'{entry["port"]}/{entry["protocol"]}' for entry in open_ports)
    return (
        f"The approved lab target responded to a light TCP scan and exposed {len(open_ports)} open port(s): {port_list}. "
        f"Detected service fingerprints include {services}. These results should only be used for the authorized lab environment."
    )


@app.get("/")
def home() -> str:
    return render_template("index.html", approved_target=APPROVED_TARGET)


@app.post("/scan")
def scan() -> Any:
    if shutil.which("nmap") is None:
        return jsonify(
            {
                "ok": False,
                "error": "Nmap is not installed or not in PATH. Install nmap, then rerun the app.",
            }
        ), 500

    try:
        completed = subprocess.run(
            SCAN_COMMAND,
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return jsonify({"ok": False, "error": "The scan timed out. Verify the lab target is online."}), 504
    except Exception as exc:  # pragma: no cover
        return jsonify({"ok": False, "error": f"Unexpected scan error: {exc}"}), 500

    if completed.returncode not in (0, 1):
        return jsonify(
            {
                "ok": False,
                "error": completed.stderr.strip() or "Nmap returned an unexpected error.",
            }
        ), 500

    try:
        open_ports = parse_nmap_xml(completed.stdout)
    except ET.ParseError:
        return jsonify(
            {
                "ok": False,
                "error": "Could not parse nmap output. Check whether your installed nmap version supports XML output.",
            }
        ), 500

    return jsonify(
        {
            "ok": True,
            "target": APPROVED_TARGET,
            "command": " ".join(SCAN_COMMAND),
            "ports": open_ports,
            "summary": build_assistant_summary(open_ports),
        }
    )


if __name__ == "__main__":
    app.run(debug=True)
