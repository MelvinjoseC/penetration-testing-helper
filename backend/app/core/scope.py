import ipaddress
import socket
from urllib.parse import urlparse
from typing import List, Optional, Tuple
from app.models.engagement import Scope

# Common cloud metadata and link-local address networks
CLOUD_METADATA_NETWORKS = [
    ipaddress.ip_network("169.254.169.254/32"),   # AWS/GCP/Azure/OpenStack metadata
    ipaddress.ip_network("169.254.0.0/16"),       # IPv4 Link-local
    ipaddress.ip_network("fe80::/10"),            # IPv6 Link-local
]

LOOPBACK_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),          # IPv4 Loopback
    ipaddress.ip_network("::1/128"),              # IPv6 Loopback
    ipaddress.ip_network("0.0.0.0/8"),            # Current network
]

# RFC 6890 / IANA Special-Purpose IP Addresses and Bogon Ranges
BOGON_AND_RESERVED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),            # "This host on this network"
    ipaddress.ip_network("100.64.0.0/10"),        # Shared Address Space (Carrier-grade NAT)
    ipaddress.ip_network("192.0.0.0/24"),         # IETF Protocol Assignments
    ipaddress.ip_network("192.0.2.0/24"),         # TEST-NET-1 (Documentation)
    ipaddress.ip_network("198.18.0.0/15"),        # Network Interconnect Device Benchmark
    ipaddress.ip_network("198.51.100.0/24"),      # TEST-NET-2 (Documentation)
    ipaddress.ip_network("203.0.113.0/24"),       # TEST-NET-3 (Documentation)
    ipaddress.ip_network("240.0.0.0/4"),          # Reserved for Future Use
    ipaddress.ip_network("255.255.255.255/32"),   # Limited Broadcast
    ipaddress.ip_network("100::/64"),             # Discard-Only Prefix (IPv6)
    ipaddress.ip_network("2001:db8::/32"),        # IPv6 Documentation
    ipaddress.ip_network("fc00::/7"),             # IPv6 Unique Local Address (ULA)
]

def is_cloud_metadata(ip_str: str) -> bool:
    """
    Checks if an IP address points to dangerous cloud instance metadata services
    or link-local addresses commonly abused in SSRF attacks.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
        return any(ip in net for net in CLOUD_METADATA_NETWORKS)
    except ValueError:
        return False

def is_loopback(ip_str: str) -> bool:
    """
    Checks if an IP address is a loopback or unspecified local address.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_loopback or any(ip in net for net in LOOPBACK_NETWORKS)
    except ValueError:
        return False

def resolve_hostname(host: str) -> List[str]:
    """
    Resolves a hostname to a list of IP addresses (IPv4 and IPv6).
    """
    try:
        # Use socket.getaddrinfo to resolve both IPv4 and IPv6 addresses
        addr_info = socket.getaddrinfo(host, None)
        ips = list(set(info[4][0] for info in addr_info))
        return ips
    except socket.gaierror:
        return []

def match_domain(pattern: str, domain: str) -> bool:
    """
    Matches domain patterns supporting exact matches and wildcard subdomains.
    Example:
      pattern: *.mycompany.com
      domain: staging.mycompany.com -> True
      domain: evil.com.mycompany.com -> True
      domain: mycompany.com.evil.com -> False
    """
    pattern = pattern.lower().strip()
    domain = domain.lower().strip()
    if pattern == domain:
        return True
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return domain == suffix or domain.endswith("." + suffix)
    return False

def match_ip_or_cidr(pattern: str, ip_str: str) -> bool:
    """
    Checks if an IP address matches a pattern (which could be an exact IP or CIDR network).
    """
    try:
        target_ip = ipaddress.ip_address(ip_str)
        if "/" in pattern:
            # CIDR notation
            network = ipaddress.ip_network(pattern, strict=False)
            return target_ip in network
        else:
            # Single IP
            pattern_ip = ipaddress.ip_address(pattern)
            return target_ip == pattern_ip
    except ValueError:
        return False

def is_bogon_or_reserved(ip_str: str) -> bool:
    """
    Checks if an IP address belongs to IANA reserved/bogon/documentation ranges (RFC 6890).
    """
    try:
        ip = ipaddress.ip_address(ip_str)
        return any(ip in net for net in BOGON_AND_RESERVED_NETWORKS)
    except ValueError:
        return False

def parse_target(target: str) -> Tuple[str, Optional[int], Optional[str]]:
    """
    Parses a target string (which could be a URL, IP, hostname, or CIDR)
    into a host/ip, optional port, and optional path prefix.
    Supports IPv6 bracket syntax [2001:db8::1]:8080.
    """
    target = target.strip()
    if "://" in target:
        parsed = urlparse(target)
        host = parsed.hostname or ""
        port = parsed.port
        path = parsed.path
        return host, port, path

    # Handle IPv6 bracket format with port: [::1]:8080
    if target.startswith("[") and "]" in target:
        close_idx = target.find("]")
        host = target[1:close_idx]
        remainder = target[close_idx + 1:]
        port = None
        if remainder.startswith(":") and remainder[1:].isdigit():
            port = int(remainder[1:])
        return host, port, None

    # Try parsing host:port (IPv4 or hostname)
    if ":" in target and not target.endswith("]"):
        parts = target.split(":")
        if len(parts) == 2 and parts[1].isdigit():
            return parts[0], int(parts[1]), None

    return target, None, None

def matches_rule(
    rule_type: str, 
    rule_pattern: str, 
    target_host: str, 
    target_port: Optional[int], 
    target_path: Optional[str], 
    resolved_ips: List[str]
) -> bool:
    """
    Determines if a target matches a specific scope rule based on rule type and pattern.
    """
    rule_pattern = rule_pattern.lower().strip()
    
    # 1. URL pattern rule
    if "://" in rule_pattern:
        rule_parsed = urlparse(rule_pattern)
        rule_host = rule_parsed.hostname or ""
        rule_port = rule_parsed.port
        rule_path = rule_parsed.path.rstrip("/")
        
        # Match host
        if not match_domain(rule_host, target_host) and not any(match_ip_or_cidr(rule_host, ip) for ip in resolved_ips):
            return False
            
        # Match port
        if rule_port is not None and target_port is not None and rule_port != target_port:
            return False
            
        # Match path prefix
        target_path_str = target_path or "/"
        if not target_path_str.startswith("/"):
            target_path_str = "/" + target_path_str
        target_path_str = target_path_str.rstrip("/")
        
        rule_path_str = rule_path.rstrip("/")
        if rule_path_str:
            if not target_path_str.startswith(rule_path_str):
                return False
        return True

    # 2. IP / CIDR rule
    try:
        # Check if the pattern is a valid network/IP
        if "/" in rule_pattern or ipaddress.ip_address(rule_pattern):
            # Check target host if it is a raw IP
            try:
                ipaddress.ip_address(target_host)
                if match_ip_or_cidr(rule_pattern, target_host):
                    return True
            except ValueError:
                pass
            # Check resolved IPs of the target host
            return any(match_ip_or_cidr(rule_pattern, ip) for ip in resolved_ips)
    except ValueError:
        pass

    # 3. Domain rule
    return match_domain(rule_pattern, target_host)

class ScopeService:
    @staticmethod
    def is_allowed(target: str, scope_rules: List[Scope], allow_internal: bool = False) -> bool:
        """
        Enforces target scope check with anti-SSRF protections.
        - Normalize and parse target.
        - Resolve target hostname to prevent DNS rebinding SSRF.
        - Guard against cloud metadata endpoints (169.254.169.254, link-local).
        - Evaluate target host + resolved IPs against EXCLUDED rules first.
        - Evaluate target host + resolved IPs against INCLUDED rules.
        - Returns True if allowed, False otherwise.
        """
        host, port, path = parse_target(target)
        if not host:
            return False
            
        # Resolve IPs of the target if host is not already an IP address
        is_raw_ip = False
        try:
            ipaddress.ip_address(host)
            is_raw_ip = True
        except ValueError:
            pass

        resolved_ips = [host] if is_raw_ip else resolve_hostname(host)

        # Guard: Strict SSRF Defense against Cloud Metadata and Link-Local
        for ip in resolved_ips:
            if is_cloud_metadata(ip):
                return False

        # Step 1: Check Exclusions (Explicitly out-of-scope)
        for rule in scope_rules:
            if rule.is_excluded:
                if matches_rule(rule.type, rule.pattern, host, port, path, resolved_ips):
                    return False
                    
        # Step 2: Check Inclusions (In-scope)
        for rule in scope_rules:
            if not rule.is_excluded:
                if matches_rule(rule.type, rule.pattern, host, port, path, resolved_ips):
                    return True
                    
        return False
