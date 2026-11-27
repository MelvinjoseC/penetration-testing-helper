import asyncio
import socket
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
from app.scanners.base import ScannerPlugin, NormalizedFinding

COMMON_PORTS = [
    (21, "FTP", "High", "CWE-319", "Unencrypted FTP service exposed"),
    (22, "SSH", "Info", "CWE-200", "SSH Remote Management Port"),
    (23, "Telnet", "Critical", "CWE-319", "Legacy Unencrypted Telnet Service Exposed"),
    (25, "SMTP", "Low", "CWE-200", "Mail Transfer Service"),
    (80, "HTTP", "Info", "CWE-319", "Plaintext HTTP Web Service"),
    (443, "HTTPS", "Info", "CWE-319", "Encrypted HTTPS Web Service"),
    (3306, "MySQL", "High", "CWE-200", "Relational Database Port Exposed to Internet"),
    (5432, "PostgreSQL", "High", "CWE-200", "PostgreSQL Database Port Exposed to Internet"),
    (6379, "Redis", "Critical", "CWE-306", "Redis In-Memory Store Exposed without Network Segmentation"),
    (8080, "HTTP-Proxy/Alt", "Info", "CWE-200", "Alternative HTTP Service"),
    (8443, "HTTPS-Alt", "Info", "CWE-200", "Alternative HTTPS Service"),
    (9200, "Elasticsearch", "High", "CWE-306", "Elasticsearch Cluster Port Exposed")
]

class PortFingerprintScannerPlugin(ScannerPlugin):
    name = "port_fingerprint_scanner"
    version = "1.0.0"
    risk_level = "safe"

    async def _check_port(self, host: str, port: int, timeout: float = 1.0) -> Optional[Dict[str, Any]]:
        loop = asyncio.get_event_loop()
        def _probe():
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(timeout)
                res = s.connect_ex((host, port))
                banner = ""
                if res == 0:
                    try:
                        s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                        banner = s.recv(256).decode("utf-8", errors="ignore").strip()
                    except Exception:
                        pass
                s.close()
                return {"port": port, "open": res == 0, "banner": banner}
            except Exception:
                return {"port": port, "open": False, "banner": ""}
        return await loop.run_in_executor(None, _probe)

    async def execute(self, target: str, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        if "://" in target:
            host = urlparse(target).hostname or target
        else:
            host = target.split("/")[0].split(":")[0]

        ports_to_check = config.get("ports", [p[0] for p in COMMON_PORTS])
        tasks = [self._check_port(host, port) for port in ports_to_check]
        results = await asyncio.gather(*tasks)

        open_ports = [r for r in results if r and r.get("open")]
        return [{
            "host": host,
            "open_ports": open_ports
        }]

    def parse_results(self, raw_results: List[Dict[str, Any]]) -> List[NormalizedFinding]:
        findings: List[NormalizedFinding] = []
        port_meta = {p[0]: p for p in COMMON_PORTS}

        for res in raw_results:
            host = res.get("host", "target")
            open_ports = res.get("open_ports", [])

            for p_info in open_ports:
                port = p_info["port"]
                banner = p_info.get("banner", "")
                meta = port_meta.get(port, (port, "Unknown Service", "Low", "CWE-200", f"Custom Port {port}"))
                _, service, severity, cwe, desc = meta

                findings.append(NormalizedFinding(
                    title=f"Exposed Service Port: {service} (Port {port})",
                    severity=severity,
                    confidence="Confirmed",
                    url=f"tcp://{host}:{port}",
                    endpoint=str(port),
                    description=f"Port {port} ({service}) is open and accessible from external networks. {desc}.",
                    technical_details=f"Banner grab response: {banner or 'No immediate banner'}",
                    cwe=cwe,
                    owasp_category="A05:2021-Security Misconfiguration",
                    cvss=7.5 if severity == "High" else (9.0 if severity == "Critical" else 3.5),
                    remediation=f"Ensure port {port} ({service}) is blocked by perimeter firewalls or restricted to trusted administrative IP addresses."
                ))
        return findings
