from typing import Dict, List, Type
from app.scanners.base import ScannerPlugin
from app.scanners.http_tls_scanner import HttpTlsScannerPlugin
from app.scanners.passive_dns_scanner import PassiveDnsScannerPlugin
from app.scanners.security_headers_scanner import SecurityHeadersScannerPlugin
from app.scanners.subdomain_scanner import SubdomainEnumerationScannerPlugin
from app.scanners.tls_cert_scanner import TlsCertificateScannerPlugin
from app.scanners.tech_detector_scanner import TechDetectorScannerPlugin
from app.scanners.port_fingerprint_scanner import PortFingerprintScannerPlugin

class ScannerRegistry:
    _registry: Dict[str, Type[ScannerPlugin]] = {}

    @classmethod
    def register(cls, plugin_cls: Type[ScannerPlugin]):
        cls._registry[plugin_cls.name] = plugin_cls

    @classmethod
    def get_plugin(cls, name: str) -> ScannerPlugin:
        if name in cls._registry:
            return cls._registry[name]()
        raise KeyError(f"Plugin '{name}' not found in registry.")

    @classmethod
    def list_plugins(cls) -> List[Dict[str, str]]:
        return [
            {
                "name": p.name,
                "version": p.version,
                "risk_level": p.risk_level
            }
            for p in cls._registry.values()
        ]

    @classmethod
    def get_plugins_for_profile(cls, profile: str) -> List[ScannerPlugin]:
        """
        Returns plugin instances compatible with the execution profile:
        - 'passive': passive plugins only (no active network connections directly to target endpoints beyond OSINT/DNS)
        - 'safe': passive + safe inspection plugins (HTTP headers, TLS, non-destructive banner probing)
        - 'intrusive' / 'full': all registered plugins
        """
        plugins = []
        for plugin_cls in cls._registry.values():
            inst = plugin_cls()
            if profile == "passive":
                if inst.risk_level == "passive":
                    plugins.append(inst)
            elif profile == "safe":
                if inst.risk_level in ["passive", "safe"]:
                    plugins.append(inst)
            else:
                plugins.append(inst)
        return plugins

# Auto-register core plugins
ScannerRegistry.register(HttpTlsScannerPlugin)
ScannerRegistry.register(PassiveDnsScannerPlugin)
ScannerRegistry.register(SecurityHeadersScannerPlugin)
ScannerRegistry.register(SubdomainEnumerationScannerPlugin)
ScannerRegistry.register(TlsCertificateScannerPlugin)
ScannerRegistry.register(TechDetectorScannerPlugin)
ScannerRegistry.register(PortFingerprintScannerPlugin)
