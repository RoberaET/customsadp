#!/usr/bin/env python3
"""
Custom SADP — Local Hikvision camera discovery, classification & network configuration helper.
Binds only to 127.0.0.1. Uses Python's standard library only (Python 3.9+); no pip packages required.
"""
import argparse
import concurrent.futures
import http.client
import ipaddress
import json
import re
import select
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
import webbrowser
import xml.etree.ElementTree as ET
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
from xml.sax.saxutils import escape as xml_escape

def get_resource_root():
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent


ROOT = get_resource_root()
APP_NAME = "Custom SADP"
APP_VERSION = "3.4"
STARTUP_REG_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
STARTUP_REG_NAME = "CustomSADP"

MAX_HOSTS = 4096            # combined across every target in one scan request
TCP_WORKERS_MAX = 128       # fast parallel TCP port sweep
ISAPI_WORKERS_MAX = 24      # parallel ISAPI deviceInfo requests for reachable hosts
DEFAULT_PROBE_TIMEOUT = 0.8 # seconds for fast TCP SYN check
DEFAULT_ISAPI_TIMEOUT = 4.0 # seconds for HTTP/HTTPS ISAPI request
SADP_MULTICAST_GROUP = "239.255.255.250"
SADP_PORT = 37020
DEFAULT_SADP_TIMEOUT = 3.0  # seconds to listen for Layer-2 SADP replies

_CANCEL_LOCK = threading.Lock()
_CANCEL_EVENTS = {}


def local_name(tag):
    return tag.split("}")[-1] if "}" in tag else tag


def qn(tag, ns):
    return f"{{{ns}}}{tag}" if ns else tag


def make_ssl_context(insecure=True):
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


class _HostPasswordMgr(urllib.request.HTTPPasswordMgrWithDefaultRealm):
    """Matches credentials for the target IP across http/https redirects and ports."""

    def __init__(self, target_host, username, password):
        super().__init__()
        self._target_host = target_host
        self._creds = (username, password)

    def find_user_password(self, realm, authuri):
        parsed = urlparse(authuri)
        if parsed.hostname == self._target_host:
            return self._creds
        return super().find_user_password(realm, authuri)


def build_opener(base_url, username, password, scheme="http", insecure_tls=True):
    parsed = urlparse(base_url)
    host = parsed.hostname or ""
    password_mgr = _HostPasswordMgr(host, username, password)
    password_mgr.add_password(None, base_url, username, password)
    handlers = [
        urllib.request.HTTPDigestAuthHandler(password_mgr),
        urllib.request.HTTPBasicAuthHandler(password_mgr),
        # Always attach HTTPSHandler so http:// -> https:// redirects honor insecure_tls
        urllib.request.HTTPSHandler(context=make_ssl_context(insecure_tls)),
    ]
    return urllib.request.build_opener(*handlers)


def validate_port(value, scheme):
    default = 80 if scheme == "http" else 443
    if value is None or value == "":
        return default
    port = int(value)
    if not (1 <= port <= 65535):
        raise ValueError(f"Port must be between 1 and 65535 (got {port}).")
    return port


def validate_netmask(mask):
    mask = str(mask or "").strip()
    if not mask:
        raise ValueError("Enter a subnet mask (e.g. 255.255.255.0).")
    try:
        ipaddress.IPv4Address(mask)
        net = ipaddress.IPv4Network(f"0.0.0.0/{mask}", strict=False)
        if str(net.netmask) != mask:
            raise ValueError("not contiguous")
    except Exception:
        raise ValueError(f"Invalid subnet mask: {mask}. Use a valid IPv4 mask like 255.255.255.0.")
    return mask


def ip_sort_key(ip_str):
    try:
        return tuple(int(p) for p in ip_str.split("."))
    except Exception:
        return (999, 999, 999, 999)


def detect_local_ipv4s():
    """Return sorted list of non-loopback, non-link-local IPv4 addresses on this machine."""
    ips = set()
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            addr = info[4][0]
            if addr and not addr.startswith("127.") and not addr.startswith("169.254."):
                ips.add(addr)
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.2)
        s.connect(("8.8.8.8", 80))
        addr = s.getsockname()[0]
        s.close()
        if addr and not addr.startswith("127.") and not addr.startswith("169.254."):
            ips.add(addr)
    except Exception:
        pass
    return sorted(ips, key=ip_sort_key)


def detect_local_subnets():
    """Best-effort detection of this computer's local IPv4 /24 subnets."""
    ips = detect_local_ipv4s()
    subnets = []
    seen = set()
    for ip in sorted(ips, key=ip_sort_key):
        try:
            net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
            cidr = str(net)
            if cidr not in seen:
                seen.add(cidr)
                subnets.append({"ip": ip, "cidr": cidr})
        except Exception:
            continue
    return subnets


# ---------------------------------------------------------------- target parsing

def parse_target_list(field):
    """
    Parse comma/space/newline-separated targets:
    - CIDR notation: 10.10.162.0/24
    - Single IPv4:   192.168.1.64
    - Short range:   192.168.1.10-50
    - Full range:    192.168.1.10-192.168.1.50
    """
    parts = [c.strip() for c in re.split(r"[,\s;]+", str(field or "").strip()) if c.strip()]
    if not parts:
        raise ValueError("Enter at least one network (CIDR), IP address, or IP range.")

    hosts = []
    seen = set()
    normalized_targets = []

    def add_host(addr_obj):
        if addr_obj.version != 4:
            raise ValueError("Only IPv4 addresses are currently supported.")
        s = str(addr_obj)
        if s not in seen:
            seen.add(s)
            hosts.append(s)
            if len(hosts) > MAX_HOSTS:
                raise ValueError(
                    f"More than {MAX_HOSTS} host addresses requested. Use smaller subnets or ranges."
                )

    for part in parts:
        if "-" in part and "/" not in part:
            left, right = [x.strip() for x in part.split("-", 1)]
            start_ip = ipaddress.IPv4Address(left)
            if re.fullmatch(r"\d{1,3}", right):
                last_octet = int(right)
                if not (0 <= last_octet <= 255):
                    raise ValueError(f"Invalid IP range end in '{part}'.")
                base = left.rsplit(".", 1)[0]
                end_ip = ipaddress.IPv4Address(f"{base}.{last_octet}")
            else:
                end_ip = ipaddress.IPv4Address(right)
            if int(end_ip) < int(start_ip):
                raise ValueError(f"Invalid IP range '{part}': end is lower than start.")
            if int(end_ip) - int(start_ip) + 1 > MAX_HOSTS:
                raise ValueError(f"Range '{part}' exceeds the maximum of {MAX_HOSTS} hosts.")
            for val in range(int(start_ip), int(end_ip) + 1):
                add_host(ipaddress.IPv4Address(val))
            normalized_targets.append(f"{start_ip}-{end_ip}")
        else:
            net = ipaddress.ip_network(part, strict=False)
            if net.version != 4:
                raise ValueError(f"Only IPv4 networks are supported: '{part}'.")
            if net.num_addresses > MAX_HOSTS + 2:
                raise ValueError(
                    f"Network '{part}' has {net.num_addresses} addresses; maximum is {MAX_HOSTS}. Use smaller subnets."
                )
            for h in net.hosts():
                add_host(h)
            normalized_targets.append(str(net) if "/" in part else str(net.network_address))

    if not hosts:
        raise ValueError("No usable host addresses in the targets given.")
    hosts.sort(key=ip_sort_key)
    return hosts, normalized_targets


# ---------------------------------------------------------------- discovery

def tcp_probe(ip, port, timeout):
    """Fast TCP connect check. Returns (ip, is_open, rtt_ms)."""
    t0 = time.perf_counter()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            rtt = (time.perf_counter() - t0) * 1000.0
            return ip, True, round(rtt, 1)
    except OSError:
        rtt = (time.perf_counter() - t0) * 1000.0
        return ip, False, round(rtt, 1)


def parse_device_info(xml_bytes):
    root = ET.fromstring(xml_bytes)
    root_name = local_name(root.tag).lower()
    data = {}
    for el in root.iter():
        if len(el) == 0:
            key = local_name(el.tag).lower()
            val = (el.text or "").strip()
            if val and key not in data:
                data[key] = val

    is_device_info = (
        "deviceinfo" in root_name
        or any(k in data for k in ("devicename", "serialnumber", "macaddress", "model"))
    )
    if not is_device_info:
        return None

    return {
        "name": data.get("devicename", ""),
        "mac": data.get("macaddress", ""),
        "model": data.get("model", ""),
        "serial": data.get("serialnumber", ""),
        "firmware": data.get("firmwareversion", ""),
        "device_type": data.get("devicetype", ""),
    }


def query_camera(ip, username, password, scheme, port, timeout, insecure_tls=True):
    """Query /ISAPI/System/deviceInfo on a host whose TCP port is already confirmed open."""
    base_url = f"{scheme}://{ip}:{port}/"
    url = f"{base_url}ISAPI/System/deviceInfo"
    opener = build_opener(base_url, username, password, scheme=scheme, insecure_tls=insecure_tls)
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/xml, text/xml;q=0.9, */*;q=0.1",
            "Connection": "close",
        },
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(256 * 1024)
        try:
            info = parse_device_info(body)
        except ET.ParseError:
            return {
                "ip": ip,
                "status": "Not Hikvision",
                "error": "Port open, but response was not valid ISAPI XML.",
            }
        if not info:
            return {
                "ip": ip,
                "status": "Not Hikvision",
                "error": "Port open, but device did not return Hikvision DeviceInfo.",
            }
        info.update({"ip": ip, "status": "Online", "error": ""})
        return info
    except urllib.error.HTTPError as e:
        if e.code == 401:
            return {
                "ip": ip,
                "status": "Authentication failed",
                "error": "HTTP 401: check username/password",
            }
        if e.code == 403:
            return {
                "ip": ip,
                "status": "Access denied",
                "error": "HTTP 403: user lacks permission to read device info",
            }
        if e.code == 404:
            return {
                "ip": ip,
                "status": "Not Hikvision",
                "error": "HTTP 404: /ISAPI/System/deviceInfo not found",
            }
        return {
            "ip": ip,
            "status": "HTTP error",
            "error": f"HTTP {e.code}",
        }
    except urllib.error.URLError as e:
        reason = e.reason
        if isinstance(reason, ssl.SSLError):
            return {"ip": ip, "status": "TLS error", "error": f"HTTPS/TLS error: {reason}"}
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return {"ip": ip, "status": "Timeout", "error": "Port open, ISAPI request timed out."}
        return {"ip": ip, "status": "Connection error", "error": str(reason)}
    except (TimeoutError, socket.timeout):
        return {"ip": ip, "status": "Timeout", "error": "Port open, ISAPI request timed out."}
    except ssl.SSLError as e:
        return {"ip": ip, "status": "TLS error", "error": f"HTTPS/TLS error: {e}"}
    except Exception as e:
        return {"ip": ip, "status": "Connection error", "error": str(e)}


# ------------------------------------------------- network-parameter writes

def parse_response_status(xml_bytes):
    try:
        root = ET.fromstring(xml_bytes)
        if "responsestatus" not in local_name(root.tag).lower():
            return None
        data = {local_name(el.tag).lower(): (el.text or "").strip() for el in root.iter() if len(el) == 0}
        return {
            "code": data.get("statuscode", ""),
            "string": data.get("statusstring", ""),
            "sub": data.get("substatuscode", ""),
        }
    except Exception:
        return None


def set_camera_network(ip, username, password, scheme, port, timeout, new_ip, new_mask, new_gateway, insecure_tls=True):
    base_origin = f"{scheme}://{ip}:{port}/"
    endpoint = f"{base_origin}ISAPI/System/Network/interfaces/1/ipAddress"
    opener = build_opener(base_origin, username, password, scheme=scheme, insecure_tls=insecure_tls)

    try:
        get_req = urllib.request.Request(
            endpoint,
            headers={"Accept": "application/xml", "Connection": "close"},
        )
        with opener.open(get_req, timeout=timeout) as r:
            xml_bytes = r.read(64 * 1024)
    except urllib.error.HTTPError as e:
        code = "HTTP 401: check username/password" if e.code == 401 else f"HTTP {e.code}"
        return {
            "ip": ip, "new_ip": new_ip, "status": "Failed",
            "detail": f"Could not read the camera's current network config ({code}).",
        }
    except Exception as e:
        return {
            "ip": ip, "new_ip": new_ip, "status": "Failed",
            "detail": f"Could not reach the camera: {e}",
        }

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return {
            "ip": ip, "new_ip": new_ip, "status": "Failed",
            "detail": "Unexpected response format; this firmware may use a different schema.",
        }

    ns = root.tag.split("}")[0].strip("{") if "}" in root.tag else ""
    ip_el = root.find(qn("ipAddress", ns))
    mask_el = root.find(qn("subnetMask", ns))
    gw_el = root.find(qn("DefaultGateway", ns))

    if ip_el is None or mask_el is None:
        return {
            "ip": ip, "new_ip": new_ip, "status": "Failed",
            "detail": "Camera response is missing expected fields; firmware may differ from what this tool expects.",
        }

    ip_el.text = new_ip
    mask_el.text = new_mask
    if new_gateway:
        if gw_el is None:
            gw_el = ET.SubElement(root, qn("DefaultGateway", ns))
        gw_ip_el = gw_el.find(qn("ipAddress", ns))
        if gw_ip_el is None:
            gw_ip_el = ET.SubElement(gw_el, qn("ipAddress", ns))
        gw_ip_el.text = new_gateway

    body = b'<?xml version="1.0" encoding="UTF-8"?>' + ET.tostring(root, encoding="utf-8")
    put_req = urllib.request.Request(
        endpoint,
        data=body,
        method="PUT",
        headers={"Content-Type": "application/xml", "Connection": "close"},
    )
    try:
        with opener.open(put_req, timeout=timeout) as r:
            resp_bytes = r.read(8192)
        rs = parse_response_status(resp_bytes)
        if rs and rs.get("code") == "7":
            return {
                "ip": ip, "new_ip": new_ip, "status": "Applied",
                "detail": "Settings accepted — camera reports reboot is required to take effect.",
            }
        if rs and rs.get("code") and rs.get("code") not in ("1", "7"):
            return {
                "ip": ip, "new_ip": new_ip, "status": "Failed",
                "detail": f"Camera reported error: {rs.get('string') or rs.get('sub') or ('code ' + rs['code'])}.",
            }
        return {
            "ip": ip, "new_ip": new_ip, "status": "Applied",
            "detail": "Camera accepted the new network settings.",
        }
    except urllib.error.HTTPError as e:
        if e.code == 401:
            return {
                "ip": ip, "new_ip": new_ip, "status": "Failed",
                "detail": "HTTP 401: check username/password",
            }
        return {
            "ip": ip, "new_ip": new_ip, "status": "Failed",
            "detail": f"Camera rejected the change (HTTP {e.code}).",
        }
    except (ConnectionResetError, http.client.RemoteDisconnected, urllib.error.URLError, TimeoutError, socket.timeout) as e:
        return {
            "ip": ip, "new_ip": new_ip, "status": "Uncertain",
            "detail": "Connection dropped while applying. This is normal when a camera changes its own IP mid-response — re-scan the new address to confirm.",
        }
    except Exception as e:
        return {
            "ip": ip, "new_ip": new_ip, "status": "Uncertain",
            "detail": f"No confirmation received: {e}",
        }


# ------------------------------------------------- SADP Layer-2 multicast discovery

def parse_sadp_response(xml_bytes, source_ip=""):
    """Parse a Hikvision SADP ProbeMatch UDP XML response."""
    text = xml_bytes.decode("utf-8", errors="ignore").strip().lstrip("\ufeff")
    if "<ProbeMatch" not in text and "<probematch" not in text.lower():
        return None
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None

    data = {}
    for el in root.iter():
        if len(el) == 0:
            key = local_name(el.tag).lower()
            val = (el.text or "").strip()
            if val and key not in data:
                data[key] = val

    ip = data.get("ipv4address") or data.get("ip") or source_ip
    mac = data.get("mac", "")
    if not ip and not mac:
        return None

    activated_raw = data.get("activated", "").lower()
    if activated_raw in ("true", "1", "yes"):
        activated = True
    elif activated_raw in ("false", "0", "no"):
        activated = False
    else:
        activated = None

    http_port_raw = data.get("httpport", "")
    try:
        http_port = int(http_port_raw) if http_port_raw else 80
    except ValueError:
        http_port = 80

    return {
        "ip": ip,
        "mac": mac,
        "name": data.get("devicename", ""),
        "model": data.get("devicedescription", "") or data.get("model", ""),
        "serial": data.get("devicesn", "") or data.get("serialnumber", ""),
        "firmware": data.get("softwareversion", "") or data.get("firmwareversion", ""),
        "device_type": data.get("devicetype", ""),
        "subnet_mask": data.get("ipv4subnetmask", ""),
        "gateway": data.get("ipv4gateway", ""),
        "dhcp": data.get("dhcp", "").lower() in ("true", "1"),
        "http_port": http_port,
        "activated": activated,
        "discovery": "sadp",
        "status": (
            "SADP · Inactive" if activated is False
            else "SADP · Activated" if activated is True
            else "SADP"
        ),
        "error": (
            "Factory default / unactivated — activate before using ISAPI or Live View."
            if activated is False else ""
        ),
    }


def _build_sadp_probe():
    probe_id = str(uuid.uuid4()).upper()
    return (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<Probe><Uuid>{probe_id}</Uuid><Types>inquiry</Types></Probe>'
    ).encode("utf-8")


# ------------------------------------------------- Live View snapshot proxy

def fetch_camera_snapshot(ip, username, password, scheme, port, channel, timeout, insecure_tls=True):
    """Fetch a single JPEG frame from /ISAPI/Streaming/channels/<channel>/picture."""
    base_url = f"{scheme}://{ip}:{port}/"
    url = f"{base_url}ISAPI/Streaming/channels/{channel}/picture"
    opener = build_opener(base_url, username, password, scheme=scheme, insecure_tls=insecure_tls)
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "image/jpeg, image/*;q=0.8, */*;q=0.1",
            "Connection": "close",
        },
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            data = resp.read(10 * 1024 * 1024)
            ctype = resp.headers.get("Content-Type", "image/jpeg").split(";")[0].strip() or "image/jpeg"
        if not data:
            return None, None, (502, "Camera returned an empty snapshot.")
        if not ctype.startswith("image/") and not data.startswith(b"\xff\xd8"):
            return None, None, (502, f"Unexpected response type from camera ({ctype}).")
        return data, ("image/jpeg" if data.startswith(b"\xff\xd8") else ctype), None
    except urllib.error.HTTPError as e:
        if e.code == 401:
            return None, None, (401, "Authentication failed (HTTP 401). Check username/password for this camera.")
        if e.code == 403:
            return None, None, (403, "Access denied (HTTP 403). User lacks Live View / snapshot permission.")
        if e.code == 404:
            return None, None, (404, f"Snapshot endpoint not found for channel {channel} (HTTP 404).")
        return None, None, (502, f"Camera returned HTTP {e.code}.")
    except urllib.error.URLError as e:
        reason = e.reason
        if isinstance(reason, ssl.SSLError):
            return None, None, (502, f"TLS error: {reason}")
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return None, None, (504, "Snapshot request timed out.")
        return None, None, (502, f"Could not reach camera: {reason}")
    except (TimeoutError, socket.timeout):
        return None, None, (504, "Snapshot request timed out.")
    except ssl.SSLError as e:
        return None, None, (502, f"TLS error: {e}")
    except Exception as e:
        return None, None, (502, str(e))


# ------------------------------------------------- device & OSD rename

def _replace_xml_tag_text(xml_bytes, tag_names, new_value):
    """
    Replace the text of the first matching XML tag while preserving original namespaces,
    attributes, and formatting verbatim (avoids ElementTree ns0: prefixes that break
    strict Hikvision firmware).
    """
    text = xml_bytes.decode("utf-8", errors="replace").lstrip("\ufeff")
    # Validate XML first so we never mutate malformed responses
    try:
        ET.fromstring(text)
    except ET.ParseError:
        return None, "Unexpected XML format from camera."

    escaped = xml_escape(new_value)
    for tag in tag_names:
        # Paired tag <tag ...>...</tag> (supports optional prefix like ns0:tag)
        paired = re.compile(
            rf"(<(?:\w+:)?{re.escape(tag)}(?:\s[^>]*)?>)(.*?)(</(?:\w+:)?{re.escape(tag)}\s*>)",
            re.DOTALL | re.IGNORECASE,
        )
        new_text, count = paired.subn(lambda m: f"{m.group(1)}{escaped}{m.group(3)}", text, count=1)
        if count:
            return new_text.encode("utf-8"), None

        # Self-closing <tag .../>
        self_close = re.compile(
            rf"(<(?:\w+:)?{re.escape(tag)}(\s[^>]*)?)\s*/>",
            re.IGNORECASE,
        )
        new_text, count = self_close.subn(lambda m: f"{m.group(1)}>{escaped}</{tag}>", text, count=1)
        if count:
            return new_text.encode("utf-8"), None

    return None, f"Missing expected XML field ({' / '.join(tag_names)})."


def _isapi_update_xml_tag(opener, endpoint, tag_names, new_value, timeout):
    """GET an ISAPI XML resource, replace the target tag text, and PUT it back."""
    try:
        get_req = urllib.request.Request(
            endpoint,
            headers={"Accept": "application/xml", "Connection": "close"},
        )
        with opener.open(get_req, timeout=timeout) as r:
            xml_bytes = r.read(128 * 1024)
    except urllib.error.HTTPError as e:
        code = "HTTP 401: check username/password" if e.code == 401 else f"HTTP {e.code}"
        return {"ok": False, "code": e.code, "detail": f"GET failed ({code})."}
    except Exception as e:
        return {"ok": False, "code": 0, "detail": f"GET failed: {e}"}

    new_body, err = _replace_xml_tag_text(xml_bytes, tag_names, new_value)
    if err:
        return {"ok": False, "code": 0, "detail": err}

    try:
        put_req = urllib.request.Request(
            endpoint,
            data=new_body,
            method="PUT",
            headers={"Content-Type": "application/xml", "Connection": "close"},
        )
        with opener.open(put_req, timeout=timeout) as r:
            resp_bytes = r.read(8192)
        rs = parse_response_status(resp_bytes)
        if rs and rs.get("code") == "7":
            return {"ok": True, "code": 200, "detail": "Updated (reboot required)."}
        if rs and rs.get("code") and rs.get("code") not in ("1", "7"):
            return {
                "ok": False, "code": 200,
                "detail": f"Rejected: {rs.get('string') or rs.get('sub') or ('code ' + rs['code'])}.",
            }
        return {"ok": True, "code": 200, "detail": "Updated."}
    except urllib.error.HTTPError as e:
        code = "HTTP 401: check username/password" if e.code == 401 else f"HTTP {e.code}"
        return {"ok": False, "code": e.code, "detail": f"PUT failed ({code})."}
    except Exception as e:
        return {"ok": False, "code": 0, "detail": f"PUT failed: {e}"}


def rename_camera(ip, username, password, scheme, port, timeout, new_name,
                  update_device_name=True, update_osd_name=True, insecure_tls=True):
    base_origin = f"{scheme}://{ip}:{port}/"
    opener = build_opener(base_origin, username, password, scheme=scheme, insecure_tls=insecure_tls)

    dev_res = None
    osd_res = None

    if update_device_name:
        dev_res = _isapi_update_xml_tag(
            opener,
            f"{base_origin}ISAPI/System/deviceInfo",
            ("deviceName",),
            new_name,
            timeout,
        )

    if update_osd_name:
        osd_res = _isapi_update_xml_tag(
            opener,
            f"{base_origin}ISAPI/System/Video/inputs/channels/1",
            ("name",),
            new_name,
            timeout,
        )
        # Fallback for firmware exposing channelNameOverlay separately
        if not osd_res["ok"] and osd_res.get("code") in (404, 0):
            alt_res = _isapi_update_xml_tag(
                opener,
                f"{base_origin}ISAPI/System/Video/inputs/channels/1/overlays/channelNameOverlay",
                ("name", "channelName"),
                new_name,
                timeout,
            )
            if alt_res["ok"]:
                osd_res = alt_res

    checks = [r for r in (dev_res, osd_res) if r is not None]
    ok_count = sum(1 for r in checks if r["ok"])
    parts = []
    if dev_res is not None:
        parts.append(f"Device name: {dev_res['detail']}")
    if osd_res is not None:
        parts.append(f"OSD name: {osd_res['detail']}")

    if checks and ok_count == len(checks):
        status = "Applied"
    elif ok_count > 0:
        status = "Partial"
    else:
        status = "Failed"

    return {
        "ip": ip,
        "new_name": new_name,
        "status": status,
        "device_name_result": dev_res,
        "osd_name_result": osd_res,
        "detail": " · ".join(parts) if parts else "Nothing selected to update.",
    }


# ------------------------------------------------- Time / NTP sync & reboot

def _parse_camera_time(xml_bytes):
    root = ET.fromstring(xml_bytes)
    data = {}
    for el in root.iter():
        if len(el) == 0:
            key = local_name(el.tag).lower()
            val = (el.text or "").strip()
            if val and key not in data:
                data[key] = val
    return {
        "time_mode": data.get("timemode", ""),
        "local_time": data.get("localtime", ""),
        "time_zone": data.get("timezone", ""),
    }


def _compute_drift_seconds(cam_time_str):
    if not cam_time_str:
        return None
    clean = cam_time_str.strip()
    # Hikvision format: 2026-12-24T16:05:12+03:00 or 2026-12-24T16:05:12Z or naive
    try:
        norm = clean.replace("Z", "+00:00")
        cam_dt = datetime.fromisoformat(norm)
        now_dt = datetime.now().astimezone()
        if cam_dt.tzinfo is None:
            cam_dt = cam_dt.replace(tzinfo=now_dt.tzinfo)
        return round((cam_dt - now_dt).total_seconds(), 1)
    except Exception:
        return None


def _local_hik_timezone():
    offset = datetime.now().astimezone().utcoffset()
    if offset is None:
        return "CST+0:00:00"
    total_sec = int(offset.total_seconds())
    # Hikvision POSIX-style sign is inverted (UTC+3 -> CST-3:00:00)
    sign = "-" if total_sec >= 0 else "+"
    total_sec = abs(total_sec)
    hh, rem = divmod(total_sec, 3600)
    mm, ss = divmod(rem, 60)
    return f"CST{sign}{hh}:{mm:02d}:{ss:02d}"


def check_camera_time(ip, username, password, scheme, port, timeout, insecure_tls=True):
    base_origin = f"{scheme}://{ip}:{port}/"
    endpoint = f"{base_origin}ISAPI/System/time"
    opener = build_opener(base_origin, username, password, scheme=scheme, insecure_tls=insecure_tls)
    try:
        req = urllib.request.Request(endpoint, headers={"Accept": "application/xml", "Connection": "close"})
        with opener.open(req, timeout=timeout) as r:
            xml_bytes = r.read(64 * 1024)
        info = _parse_camera_time(xml_bytes)
        drift = _compute_drift_seconds(info["local_time"])
        return {
            "ip": ip,
            "status": "OK",
            "time_mode": info["time_mode"],
            "local_time": info["local_time"],
            "time_zone": info["time_zone"],
            "drift_s": drift,
            "detail": (
                f"Mode: {info['time_mode'] or '?'} · Camera: {info['local_time'] or '?'}"
                + (f" (drift {drift:+.0f}s)" if drift is not None else "")
            ),
        }
    except urllib.error.HTTPError as e:
        code = "HTTP 401: check username/password" if e.code == 401 else f"HTTP {e.code}"
        return {"ip": ip, "status": "Failed", "detail": f"Could not read time ({code})."}
    except Exception as e:
        return {"ip": ip, "status": "Failed", "detail": f"Could not read time: {e}"}


def sync_camera_time(ip, username, password, scheme, port, timeout, mode="pc",
                     ntp_server="pool.ntp.org", ntp_port=123, ntp_interval=1440,
                     insecure_tls=True):
    base_origin = f"{scheme}://{ip}:{port}/"
    opener = build_opener(base_origin, username, password, scheme=scheme, insecure_tls=insecure_tls)
    time_ep = f"{base_origin}ISAPI/System/time"

    if mode == "pc":
        now = datetime.now().astimezone()
        local_str = now.strftime("%Y-%m-%dT%H:%M:%S")
        tz_str = _local_hik_timezone()
        # Try GET+patch first to preserve existing firmware namespace & elements
        try:
            get_req = urllib.request.Request(time_ep, headers={"Accept": "application/xml", "Connection": "close"})
            with opener.open(get_req, timeout=timeout) as r:
                xml_bytes = r.read(64 * 1024)
            body, err = _replace_xml_tag_text(xml_bytes, ("timeMode",), "manual")
            if not err:
                body2, err2 = _replace_xml_tag_text(body, ("localTime",), local_str)
                if not err2:
                    body = body2
                body3, err3 = _replace_xml_tag_text(body, ("timeZone",), tz_str)
                if not err3:
                    body = body3
            else:
                body = (
                    f'<?xml version="1.0" encoding="UTF-8"?>'
                    f'<Time xmlns="http://www.hikvision.com/ver20/XMLSchema">'
                    f'<timeMode>manual</timeMode>'
                    f'<localTime>{local_str}</localTime>'
                    f'<timeZone>{tz_str}</timeZone>'
                    f'</Time>'
                ).encode("utf-8")
        except urllib.error.HTTPError as e:
            code = "HTTP 401: check username/password" if e.code == 401 else f"HTTP {e.code}"
            return {"ip": ip, "status": "Failed", "detail": f"GET /time failed ({code})."}
        except Exception as e:
            return {"ip": ip, "status": "Failed", "detail": f"Could not reach camera: {e}"}

        try:
            put_req = urllib.request.Request(
                time_ep, data=body, method="PUT",
                headers={"Content-Type": "application/xml", "Connection": "close"},
            )
            with opener.open(put_req, timeout=timeout) as r:
                resp_bytes = r.read(8192)
            rs = parse_response_status(resp_bytes)
            if rs and rs.get("code") and rs.get("code") not in ("1", "7"):
                return {
                    "ip": ip, "status": "Failed",
                    "detail": f"Rejected: {rs.get('string') or rs.get('sub') or ('code ' + rs['code'])}.",
                }
            return {"ip": ip, "status": "Applied", "detail": f"Synced to PC time {local_str} ({tz_str})."}
        except urllib.error.HTTPError as e:
            code = "HTTP 401: check username/password" if e.code == 401 else f"HTTP {e.code}"
            return {"ip": ip, "status": "Failed", "detail": f"PUT /time failed ({code})."}
        except Exception as e:
            return {"ip": ip, "status": "Failed", "detail": f"PUT /time failed: {e}"}

    # NTP mode: configure /ISAPI/System/time/ntpServers/1 and switch timeMode to NTP
    ntp_ep = f"{base_origin}ISAPI/System/time/ntpServers/1"
    is_ip = False
    try:
        ipaddress.IPv4Address(ntp_server)
        is_ip = True
    except ValueError:
        is_ip = False

    addr_xml = (
        f'<addressingFormatType>ipaddress</addressingFormatType><ipAddress>{xml_escape(ntp_server)}</ipAddress>'
        if is_ip
        else f'<addressingFormatType>hostname</addressingFormatType><hostName>{xml_escape(ntp_server)}</hostName>'
    )
    ntp_body = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<NTPServer xmlns="http://www.hikvision.com/ver20/XMLSchema">'
        f'<id>1</id>'
        f'{addr_xml}'
        f'<portNo>{ntp_port}</portNo>'
        f'<synchronizeInterval>{ntp_interval}</synchronizeInterval>'
        f'</NTPServer>'
    ).encode("utf-8")

    try:
        put_ntp = urllib.request.Request(
            ntp_ep, data=ntp_body, method="PUT",
            headers={"Content-Type": "application/xml", "Connection": "close"},
        )
        with opener.open(put_ntp, timeout=timeout) as r:
            resp_bytes = r.read(8192)
        rs = parse_response_status(resp_bytes)
        if rs and rs.get("code") and rs.get("code") not in ("1", "7"):
            return {
                "ip": ip, "status": "Failed",
                "detail": f"NTP server rejected: {rs.get('string') or rs.get('sub') or ('code ' + rs['code'])}.",
            }
    except urllib.error.HTTPError as e:
        code = "HTTP 401: check username/password" if e.code == 401 else f"HTTP {e.code}"
        return {"ip": ip, "status": "Failed", "detail": f"NTP config failed ({code})."}
    except Exception as e:
        return {"ip": ip, "status": "Failed", "detail": f"NTP config failed: {e}"}

    mode_res = _isapi_update_xml_tag(opener, time_ep, ("timeMode",), "NTP", timeout)
    if not mode_res["ok"]:
        return {
            "ip": ip, "status": "Partial",
            "detail": f"NTP server set to {ntp_server}:{ntp_port}, but switching mode failed: {mode_res['detail']}",
        }
    return {
        "ip": ip, "status": "Applied",
        "detail": f"NTP enabled → {ntp_server}:{ntp_port} (every {ntp_interval} min).",
    }


def reboot_camera(ip, username, password, scheme, port, timeout, insecure_tls=True):
    base_origin = f"{scheme}://{ip}:{port}/"
    endpoint = f"{base_origin}ISAPI/System/reboot"
    opener = build_opener(base_origin, username, password, scheme=scheme, insecure_tls=insecure_tls)
    req = urllib.request.Request(
        endpoint,
        data=b"",
        method="PUT",
        headers={"Content-Type": "application/xml", "Connection": "close"},
    )
    try:
        with opener.open(req, timeout=timeout) as r:
            resp_bytes = r.read(8192)
        rs = parse_response_status(resp_bytes)
        if rs and rs.get("code") and rs.get("code") not in ("1", "7"):
            return {
                "ip": ip, "status": "Failed",
                "detail": f"Reboot rejected: {rs.get('string') or rs.get('sub') or ('code ' + rs['code'])}.",
            }
        return {"ip": ip, "status": "Rebooting", "detail": "Reboot command accepted by camera."}
    except urllib.error.HTTPError as e:
        if e.code == 401:
            return {"ip": ip, "status": "Failed", "detail": "HTTP 401: check username/password."}
        return {"ip": ip, "status": "Failed", "detail": f"Camera rejected reboot (HTTP {e.code})."}
    except (ConnectionResetError, http.client.RemoteDisconnected, urllib.error.URLError, TimeoutError, socket.timeout):
        return {
            "ip": ip, "status": "Rebooting",
            "detail": "Connection dropped during reboot command (normal — camera is restarting).",
        }
    except Exception as e:
        return {"ip": ip, "status": "Failed", "detail": f"Reboot failed: {e}"}


# ------------------------------------------------- One-click activation & NVR health

def validate_hik_password(password):
    pw = str(password or "")
    if not (8 <= len(pw) <= 16):
        raise ValueError("Password must be 8 to 16 characters long (Hikvision requirement).")
    classes = 0
    if re.search(r"[a-z]", pw):
        classes += 1
    if re.search(r"[A-Z]", pw):
        classes += 1
    if re.search(r"\d", pw):
        classes += 1
    if re.search(r"[^A-Za-z0-9]", pw):
        classes += 1
    if classes < 2:
        raise ValueError("Password must contain at least 2 of: uppercase, lowercase, numbers, symbols.")
    return pw


def activate_camera(ip, new_password, scheme="http", port=80, timeout=6.0, insecure_tls=True):
    """Attempt ISAPI activation on an inactive Hikvision device."""
    validate_hik_password(new_password)
    base_origin = f"{scheme}://{ip}:{port}/"
    endpoint = f"{base_origin}ISAPI/Security/activate"
    body = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<ActivateInfo xmlns="http://www.hikvision.com/ver20/XMLSchema">'
        f'<password>{xml_escape(new_password)}</password>'
        f'</ActivateInfo>'
    ).encode("utf-8")

    # No auth header on activation — device has no password yet
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=make_ssl_context(insecure_tls))
    )
    req = urllib.request.Request(
        endpoint,
        data=body,
        method="PUT",
        headers={"Content-Type": "application/xml", "Accept": "application/xml", "Connection": "close"},
    )
    try:
        with opener.open(req, timeout=timeout) as r:
            resp_bytes = r.read(8192)
        rs = parse_response_status(resp_bytes)
        if rs and rs.get("code") and rs.get("code") not in ("1", "7"):
            return {
                "ip": ip,
                "status": "Failed",
                "detail": f"Activation rejected: {rs.get('string') or rs.get('sub') or ('code ' + rs['code'])}.",
            }
        return {
            "ip": ip,
            "status": "Activated",
            "detail": "Camera activated with the new admin password.",
        }
    except urllib.error.HTTPError as e:
        err_body = b""
        try:
            err_body = e.read(4096)
        except Exception:
            pass
        rs = parse_response_status(err_body)
        if rs and (rs.get("sub") or rs.get("string")):
            detail = f"HTTP {e.code}: {rs.get('string') or ''} ({rs.get('sub') or ''})".strip()
        elif e.code == 403:
            detail = "HTTP 403: Device may already be activated, or requires encrypted activation via Hikvision SADP."
        elif e.code == 404:
            detail = "HTTP 404: This firmware does not expose /ISAPI/Security/activate — use Hikvision SADP or its web UI."
        else:
            detail = f"Camera returned HTTP {e.code}."
        return {"ip": ip, "status": "Failed", "detail": detail}
    except Exception as e:
        return {
            "ip": ip,
            "status": "Failed",
            "detail": f"Could not reach {ip}:{port} ({e}). If the camera is on a different subnet, temporarily set your PC to that subnet or use Hikvision SADP.",
        }


def _isapi_get_xml(opener, url, timeout):
    req = urllib.request.Request(url, headers={"Accept": "application/xml", "Connection": "close"})
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.read(512 * 1024), None, 200
    except urllib.error.HTTPError as e:
        if e.code == 401:
            return None, "Authentication failed (HTTP 401).", 401
        if e.code == 403:
            return None, "Access denied (HTTP 403).", 403
        return None, f"HTTP {e.code}", e.code
    except Exception as e:
        return None, str(e), 0


def _parse_hdd_list(xml_bytes):
    root = ET.fromstring(xml_bytes)
    hdds = []
    for el in root.iter():
        if local_name(el.tag).lower() == "hdd":
            d = {}
            for child in el.iter():
                if len(child) == 0:
                    k = local_name(child.tag).lower()
                    v = (child.text or "").strip()
                    if v and k not in d:
                        d[k] = v
            try:
                cap_mb = int(float(d.get("capacity", "0")))
            except ValueError:
                cap_mb = 0
            try:
                free_mb = int(float(d.get("freespace", "0")))
            except ValueError:
                free_mb = 0
            hdds.append({
                "id": d.get("id", ""),
                "name": d.get("hddname", "") or f"HDD {d.get('id', '?')}",
                "status": d.get("status", "unknown"),
                "type": d.get("hddtype", ""),
                "property": d.get("property", ""),
                "capacity_mb": cap_mb,
                "free_mb": free_mb,
                "used_mb": max(0, cap_mb - free_mb) if cap_mb > 0 else 0,
            })
    return hdds


def _parse_channels_status(xml_bytes):
    root = ET.fromstring(xml_bytes)
    channels = []
    for el in root.iter():
        if local_name(el.tag).lower() in ("inputproxychannelstatus", "videostreamchannelstatus"):
            d = {}
            for child in el.iter():
                if len(child) == 0:
                    k = local_name(child.tag).lower()
                    v = (child.text or "").strip()
                    if v and k not in d:
                        d[k] = v
            channels.append({
                "id": d.get("id", ""),
                "name": d.get("name", "") or d.get("channelname", ""),
                "online": d.get("online", "").lower() in ("true", "1", "yes"),
                "ip": d.get("ipaddress", ""),
                "recording": None,
                "record_mode": "",
            })
    return channels


def _parse_record_tracks(xml_bytes):
    root = ET.fromstring(xml_bytes)
    tracks = []
    for el in root.iter():
        if local_name(el.tag).lower() == "track":
            d = {}
            for child in el.iter():
                if len(child) == 0:
                    k = local_name(child.tag).lower()
                    v = (child.text or "").strip()
                    if v and k not in d:
                        d[k] = v
            enabled_raw = d.get("enable", "").lower()
            tid = d.get("id", "")
            tracks.append({
                "id": tid,
                "channel": d.get("srcchannel", "") or (tid[:-2] if len(tid) >= 3 and tid.isdigit() else tid),
                "enabled": enabled_raw in ("true", "1", "yes") if enabled_raw else None,
                "mode": d.get("tracktype", "") or ("enabled" if enabled_raw in ("true", "1") else ""),
            })
    return tracks


def _parse_system_status(xml_bytes):
    root = ET.fromstring(xml_bytes)
    d = {}
    for child in root.iter():
        if len(child) == 0:
            k = local_name(child.tag).lower()
            v = (child.text or "").strip()
            if v and k not in d:
                d[k] = v
    uptime_s = None
    if "deviceuptime" in d:
        try:
            uptime_s = int(float(d["deviceuptime"]))
        except ValueError:
            uptime_s = None
    cpu = d.get("cpuutilization", "")
    mem_used = d.get("memoryusage", "")
    return {"uptime_s": uptime_s, "cpu_pct": cpu, "mem_usage": mem_used}


def get_device_health(ip, username, password, scheme, port, timeout, insecure_tls=True):
    base_origin = f"{scheme}://{ip}:{port}/"
    opener = build_opener(base_origin, username, password, scheme=scheme, insecure_tls=insecure_tls)

    info = {}
    info_bytes, info_err, info_code = _isapi_get_xml(opener, f"{base_origin}ISAPI/System/deviceInfo", timeout)
    if info_code == 401:
        return {"ok": False, "ip": ip, "error": "Authentication failed (HTTP 401). Check credentials."}
    if info_bytes:
        try:
            info = parse_device_info(info_bytes) or {}
        except ET.ParseError:
            info = {}

    sys_status = {"uptime_s": None, "cpu_pct": "", "mem_usage": ""}
    st_bytes, _, _ = _isapi_get_xml(opener, f"{base_origin}ISAPI/System/status", timeout)
    if st_bytes:
        try:
            sys_status = _parse_system_status(st_bytes)
        except ET.ParseError:
            pass

    hdds = []
    hdd_note = ""
    hdd_bytes, hdd_err, hdd_code = _isapi_get_xml(opener, f"{base_origin}ISAPI/ContentMgmt/Storage/hdd", timeout)
    if hdd_bytes:
        try:
            hdds = _parse_hdd_list(hdd_bytes)
        except ET.ParseError:
            hdd_note = "Could not parse HDD XML response."
    elif hdd_code == 404:
        hdd_note = "Device does not report local HDD/SD storage."
    elif hdd_err:
        hdd_note = f"Storage unavailable ({hdd_err})."

    channels = []
    ch_bytes, _, _ = _isapi_get_xml(opener, f"{base_origin}ISAPI/ContentMgmt/InputProxy/channels/status", timeout)
    if ch_bytes:
        try:
            channels = _parse_channels_status(ch_bytes)
        except ET.ParseError:
            channels = []

    tracks = []
    tr_bytes, _, _ = _isapi_get_xml(opener, f"{base_origin}ISAPI/ContentMgmt/record/tracks", timeout)
    if tr_bytes:
        try:
            tracks = _parse_record_tracks(tr_bytes)
        except ET.ParseError:
            tracks = []

    # Merge recording track enabled flag into channels when available
    if channels and tracks:
        tr_by_ch = {}
        for tr in tracks:
            key = str(tr.get("channel") or "").strip()
            if key and key not in tr_by_ch:
                tr_by_ch[key] = tr
        for ch in channels:
            tr = tr_by_ch.get(str(ch["id"]))
            if tr:
                ch["recording"] = tr["enabled"]
                ch["record_mode"] = tr["mode"]

    return {
        "ok": True,
        "ip": ip,
        "info": info,
        "system": sys_status,
        "hdds": hdds,
        "hdd_note": hdd_note,
        "channels": channels,
        "tracks": tracks,
        "error": "" if (info_bytes or st_bytes or hdd_bytes or ch_bytes or tr_bytes) else (info_err or "Device unreachable."),
    }


# ------------------------------------------------- Settings, Windows startup & update check

def get_settings_path():
    if sys.platform == "win32":
        import os
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    else:
        base = Path.home() / ".config"
    return base / "CustomSADP" / "settings.json"


def load_app_settings():
    defaults = {"update_check_url": ""}
    path = get_settings_path()
    try:
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                defaults["update_check_url"] = str(data.get("update_check_url") or "").strip()
    except Exception:
        pass
    return defaults


def save_app_settings(data):
    path = get_settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    clean = {"update_check_url": str(data.get("update_check_url") or "").strip()}
    path.write_text(json.dumps(clean, indent=2), encoding="utf-8")
    return clean


def _startup_command():
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --no-browser'
    tray_script = Path(__file__).resolve().parent / "tray_app.py"
    py = Path(sys.executable)
    pyw = py.with_name("pythonw.exe")
    exe = str(pyw if pyw.exists() else py)
    return f'"{exe}" "{tray_script}" --no-browser'


def get_startup_enabled():
    if sys.platform != "win32":
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, STARTUP_REG_KEY, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, STARTUP_REG_NAME)
            return bool(val)
    except FileNotFoundError:
        return False
    except Exception:
        return False


def set_startup_enabled(enabled):
    if sys.platform != "win32":
        return False, "Start with Windows is only supported on Windows."
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, STARTUP_REG_KEY, 0, winreg.KEY_SET_VALUE) as key:
            if enabled:
                winreg.SetValueEx(key, STARTUP_REG_NAME, 0, winreg.REG_SZ, _startup_command())
            else:
                try:
                    winreg.DeleteValue(key, STARTUP_REG_NAME)
                except FileNotFoundError:
                    pass
        return True, "Enabled" if enabled else "Disabled"
    except Exception as e:
        return False, str(e)


def _version_tuple(ver):
    parts = [int(p) for p in re.findall(r"\d+", str(ver or "0"))]
    return tuple(parts or [0])


def check_for_updates(url=None):
    target = str(url if url is not None else load_app_settings().get("update_check_url", "")).strip()
    if not target:
        return {
            "ok": True,
            "configured": False,
            "current_version": APP_VERSION,
            "latest_version": APP_VERSION,
            "update_available": False,
            "message": "No update URL configured. Add a version.json URL in Settings to enable auto-update checks.",
        }
    parsed = urlparse(target)
    if parsed.scheme not in ("http", "https"):
        return {
            "ok": False,
            "configured": True,
            "current_version": APP_VERSION,
            "error": "Update URL must start with http:// or https://.",
        }
    try:
        req = urllib.request.Request(target, headers={"Accept": "application/json", "User-Agent": f"CustomSADP/{APP_VERSION}"})
        with urllib.request.urlopen(req, timeout=6.0) as r:
            data = json.loads(r.read(65536).decode("utf-8"))
        latest = str(data.get("version") or data.get("tag_name") or "").strip().lstrip("vV")
        if not latest:
            raise ValueError("JSON response is missing a 'version' field.")
        dl_url = str(data.get("url") or data.get("html_url") or "").strip()
        notes = str(data.get("notes") or data.get("body") or "").strip()[:500]
        avail = _version_tuple(latest) > _version_tuple(APP_VERSION)
        return {
            "ok": True,
            "configured": True,
            "current_version": APP_VERSION,
            "latest_version": latest,
            "update_available": avail,
            "download_url": dl_url,
            "notes": notes,
            "message": (
                f"Update available: v{latest} (you have v{APP_VERSION})."
                if avail
                else f"You are up to date (v{APP_VERSION})."
            ),
        }
    except Exception as e:
        return {
            "ok": False,
            "configured": True,
            "current_version": APP_VERSION,
            "error": f"Update check failed: {e}",
        }


# ------------------------------------------------- HTTP server

class LocalHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    server_version = f"CustomSADP/{APP_VERSION}"

    def _headers(self, status=200, content_type="application/json; charset=utf-8", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()

    def _send_json(self, obj, status=200):
        data = json.dumps(obj).encode("utf-8")
        try:
            self._headers(status, "application/json; charset=utf-8", {"Content-Length": str(len(data))})
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass

    def _emit_ndjson(self, obj):
        line = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        self.wfile.write(line)
        self.wfile.flush()

    def _read_json(self, max_size=131072):
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError:
            raise ValueError("Invalid Content-Length header.")
        if length <= 0 or length > max_size:
            raise ValueError("Invalid request size.")
        try:
            return json.loads(self.rfile.read(length))
        except json.JSONDecodeError:
            raise ValueError("Invalid JSON payload.")

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            try:
                content = (ROOT / "index.html").read_bytes()
                self._headers(200, "text/html; charset=utf-8", {"Content-Length": str(len(content))})
                self.wfile.write(content)
            except OSError:
                self._send_json({"error": "index.html missing"}, 500)
        elif path in ("/favicon.png", "/favicon.ico"):
            try:
                icon = (ROOT / "favicon.png").read_bytes()
                self._headers(200, "image/png", {"Content-Length": str(len(icon)), "Cache-Control": "public, max-age=86400"})
                self.wfile.write(icon)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass
            except OSError:
                self._send_json({"error": "favicon.png missing"}, 404)
        elif path == "/api/health":
            self._send_json({"ok": True, "service": APP_NAME, "version": APP_VERSION})
        elif path == "/api/interfaces":
            self._send_json({"subnets": detect_local_subnets()})
        elif path == "/api/settings":
            s = load_app_settings()
            self._send_json({
                "ok": True,
                "version": APP_VERSION,
                "start_with_windows": get_startup_enabled(),
                "startup_supported": sys.platform == "win32",
                "update_check_url": s.get("update_check_url", ""),
            })
        elif path == "/api/check-update":
            self._send_json(check_for_updates())
        else:
            self._send_json({"error": "Not found"}, 404)

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/scan":
            self._scan_stream()
        elif path == "/api/sadp-discover":
            self._sadp_discover_stream()
        elif path == "/api/scan/cancel":
            self._scan_cancel()
        elif path == "/api/snapshot":
            self._snapshot()
        elif path == "/api/rename-camera":
            self._rename_camera()
        elif path == "/api/time-sync":
            self._time_sync()
        elif path == "/api/reboot":
            self._reboot()
        elif path == "/api/activate-camera":
            self._activate_camera()
        elif path == "/api/device-health":
            self._device_health()
        elif path == "/api/settings":
            self._update_settings()
        elif path == "/api/check-update":
            try:
                payload = self._read_json(8192)
                self._send_json(check_for_updates(payload.get("url")))
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
        elif path == "/api/configure-network":
            self._configure_network()
        else:
            self._send_json({"error": "Not found"}, 404)

    def _update_settings(self):
        try:
            payload = self._read_json(8192)
            current = load_app_settings()
            if "update_check_url" in payload:
                url_val = str(payload.get("update_check_url") or "").strip()
                if url_val and urlparse(url_val).scheme not in ("http", "https"):
                    raise ValueError("Update URL must start with http:// or https://.")
                current["update_check_url"] = url_val
                save_app_settings(current)
            startup_msg = ""
            if "start_with_windows" in payload:
                ok, startup_msg = set_startup_enabled(bool(payload.get("start_with_windows")))
                if not ok:
                    raise ValueError(f"Could not update startup setting: {startup_msg}")
            self._send_json({
                "ok": True,
                "version": APP_VERSION,
                "start_with_windows": get_startup_enabled(),
                "startup_supported": sys.platform == "win32",
                "update_check_url": current.get("update_check_url", ""),
                "message": startup_msg or "Settings saved.",
            })
        except Exception as e:
            self._send_json({"ok": False, "error": str(e)}, 400)

    def _activate_camera(self):
        try:
            payload = self._read_json(16384)
            ip = str(payload.get("ip", "")).strip()
            ipaddress.IPv4Address(ip)
            new_password = str(payload.get("password", ""))
            validate_hik_password(new_password)
            scheme = str(payload.get("scheme", "http")).lower()
            if scheme not in ("http", "https"):
                raise ValueError("Scheme must be http or https.")
            port = validate_port(payload.get("port"), scheme)
            timeout = max(2.0, min(float(payload.get("timeout", 6.0)), 15.0))
            insecure_tls = bool(payload.get("insecure_tls", True))
        except Exception as e:
            self._send_json({"error": str(e)}, 400)
            return

        res = activate_camera(ip, new_password, scheme=scheme, port=port, timeout=timeout, insecure_tls=insecure_tls)
        self._send_json(res)

    def _device_health(self):
        try:
            payload = self._read_json(16384)
            ip = str(payload.get("ip", "")).strip()
            ipaddress.IPv4Address(ip)
            username = str(payload.get("username", ""))
            password = str(payload.get("password", ""))
            if not username or not password:
                raise ValueError("Enter the camera/NVR username and password.")
            scheme = str(payload.get("scheme", "http")).lower()
            if scheme not in ("http", "https"):
                raise ValueError("Scheme must be http or https.")
            port = validate_port(payload.get("port"), scheme)
            timeout = max(2.0, min(float(payload.get("timeout", 6.0)), 15.0))
            insecure_tls = bool(payload.get("insecure_tls", True))
        except Exception as e:
            self._send_json({"error": str(e)}, 400)
            return

        res = get_device_health(ip, username, password, scheme, port, timeout, insecure_tls=insecure_tls)
        status_code = 401 if (not res.get("ok") and "401" in res.get("error", "")) else 200
        self._send_json(res, status_code)

    def _time_sync(self):
        try:
            payload = self._read_json(16384)
            ip = str(payload.get("ip", "")).strip()
            ipaddress.IPv4Address(ip)
            username = str(payload.get("username", ""))
            password = str(payload.get("password", ""))
            if not username or not password:
                raise ValueError("Enter the admin username and password.")
            scheme = str(payload.get("scheme", "http")).lower()
            if scheme not in ("http", "https"):
                raise ValueError("Scheme must be http or https.")
            port = validate_port(payload.get("port"), scheme)
            timeout = max(2.0, min(float(payload.get("timeout", 6.0)), 15.0))
            insecure_tls = bool(payload.get("insecure_tls", True))
            action = str(payload.get("action", "sync")).lower()
            if action == "check":
                res = check_camera_time(ip, username, password, scheme, port, timeout, insecure_tls=insecure_tls)
                self._send_json(res)
                return
            mode = str(payload.get("mode", "pc")).lower()
            if mode not in ("pc", "ntp"):
                raise ValueError("Mode must be 'pc' or 'ntp'.")
            ntp_server = str(payload.get("ntp_server", "pool.ntp.org")).strip()
            ntp_port = int(payload.get("ntp_port", 123))
            ntp_interval = max(1, min(int(payload.get("ntp_interval", 1440)), 10080))
            if mode == "ntp":
                if not ntp_server:
                    raise ValueError("Enter an NTP server IP or hostname.")
                if not (1 <= ntp_port <= 65535):
                    raise ValueError("NTP port must be between 1 and 65535.")
        except Exception as e:
            self._send_json({"error": str(e)}, 400)
            return

        res = sync_camera_time(
            ip, username, password, scheme, port, timeout,
            mode=mode, ntp_server=ntp_server, ntp_port=ntp_port, ntp_interval=ntp_interval,
            insecure_tls=insecure_tls,
        )
        self._send_json(res)

    def _reboot(self):
        try:
            payload = self._read_json(16384)
            ip = str(payload.get("ip", "")).strip()
            ipaddress.IPv4Address(ip)
            username = str(payload.get("username", ""))
            password = str(payload.get("password", ""))
            if not username or not password:
                raise ValueError("Enter the admin username and password.")
            scheme = str(payload.get("scheme", "http")).lower()
            if scheme not in ("http", "https"):
                raise ValueError("Scheme must be http or https.")
            port = validate_port(payload.get("port"), scheme)
            timeout = max(2.0, min(float(payload.get("timeout", 6.0)), 15.0))
            insecure_tls = bool(payload.get("insecure_tls", True))
        except Exception as e:
            self._send_json({"error": str(e)}, 400)
            return

        res = reboot_camera(ip, username, password, scheme, port, timeout, insecure_tls=insecure_tls)
        self._send_json(res)

    def _snapshot(self):
        try:
            payload = self._read_json(16384)
            ip = str(payload.get("ip", "")).strip()
            ipaddress.IPv4Address(ip)
            username = str(payload.get("username", ""))
            password = str(payload.get("password", ""))
            if not username or not password:
                raise ValueError("Enter the camera username and password to view live video.")
            scheme = str(payload.get("scheme", "http")).lower()
            if scheme not in ("http", "https"):
                raise ValueError("Scheme must be http or https.")
            port = validate_port(payload.get("port"), scheme)
            channel = str(payload.get("channel", "102")).strip()
            if not re.fullmatch(r"\d{1,4}", channel):
                raise ValueError("Invalid stream channel (use e.g. 101 or 102).")
            timeout = max(1.5, min(float(payload.get("timeout", 5.0)), 15.0))
            insecure_tls = bool(payload.get("insecure_tls", True))
        except Exception as e:
            self._send_json({"error": str(e)}, 400)
            return

        data, ctype, err = fetch_camera_snapshot(
            ip, username, password, scheme, port, channel, timeout, insecure_tls=insecure_tls
        )
        if err:
            status_code, msg = err
            self._send_json({"error": msg}, status_code)
            return
        try:
            self._headers(200, ctype, {"Content-Length": str(len(data)), "Connection": "close"})
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            # Browser closed/aborted the snapshot request before the image finished sending.
            pass

    def _rename_camera(self):
        try:
            payload = self._read_json(32768)
            ip = str(payload.get("ip", "")).strip()
            ipaddress.IPv4Address(ip)
            username = str(payload.get("username", ""))
            password = str(payload.get("password", ""))
            if not username or not password:
                raise ValueError("Enter the admin username and password.")
            scheme = str(payload.get("scheme", "http")).lower()
            if scheme not in ("http", "https"):
                raise ValueError("Scheme must be http or https.")
            port = validate_port(payload.get("port"), scheme)
            timeout = max(2.0, min(float(payload.get("timeout", 6.0)), 15.0))
            insecure_tls = bool(payload.get("insecure_tls", True))
            new_name = str(payload.get("new_name", "")).strip()
            if not new_name:
                raise ValueError("New camera name cannot be empty.")
            if len(new_name) > 64:
                raise ValueError("Camera name is too long (max 64 characters).")
            update_device = bool(payload.get("update_device_name", True))
            update_osd = bool(payload.get("update_osd_name", True))
            if not update_device and not update_osd:
                raise ValueError("Select at least one field to update (device name or OSD name).")
        except Exception as e:
            self._send_json({"error": str(e)}, 400)
            return

        res = rename_camera(
            ip, username, password, scheme, port, timeout, new_name,
            update_device_name=update_device,
            update_osd_name=update_osd,
            insecure_tls=insecure_tls,
        )
        self._send_json(res)

    def _sadp_discover_stream(self):
        try:
            payload = self._read_json(16384)
            listen_s = max(1.0, min(float(payload.get("listen_seconds", DEFAULT_SADP_TIMEOUT)), 10.0))
            username = str(payload.get("username", ""))
            password = str(payload.get("password", ""))
            enrich_isapi = bool(payload.get("enrich_isapi", True)) and bool(username and password)
            isapi_timeout = max(1.0, min(float(payload.get("timeout", 3.0)), 10.0))
            insecure_tls = bool(payload.get("insecure_tls", True))
            scan_id = str(payload.get("scan_id", "") or uuid.uuid4().hex)[:64]
        except Exception as e:
            self._send_json({"error": str(e)}, 400)
            return

        cancel_event = threading.Event()
        with _CANCEL_LOCK:
            _CANCEL_EVENTS[scan_id] = cancel_event

        self._headers(
            200,
            "application/x-ndjson; charset=utf-8",
            {"Connection": "close", "X-Accel-Buffering": "no"},
        )

        cancelled = False
        t_start = time.perf_counter()
        sockets = []
        senders = []
        warnings = []

        def safe_emit(obj):
            nonlocal cancelled
            try:
                self._emit_ndjson(obj)
                return True
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                cancel_event.set()
                cancelled = True
                return False

        try:
            ifaces = detect_local_ipv4s()
            if not ifaces:
                ifaces = ["0.0.0.0"]

            # Multicast listener on UDP 37020 (best effort — may be busy if official SADP is open)
            try:
                mcast_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
                mcast_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                mcast_sock.bind(("", SADP_PORT))
                for ip in ifaces:
                    try:
                        mreq = struct.pack("4s4s", socket.inet_aton(SADP_MULTICAST_GROUP), socket.inet_aton(ip))
                        mcast_sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                    except OSError:
                        pass
                mcast_sock.setblocking(False)
                sockets.append(mcast_sock)
            except OSError as e:
                warnings.append(
                    f"Could not bind multicast port {SADP_PORT} ({e}). Unicast replies are still captured."
                )

            # One sender / unicast-receiver socket per local IPv4 adapter
            for ip in ifaces:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)
                    if ip != "0.0.0.0":
                        try:
                            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
                        except OSError:
                            pass
                    s.bind((ip, 0))
                    s.setblocking(False)
                    senders.append((ip, s))
                    sockets.append(s)
                except OSError:
                    continue

            if not senders:
                safe_emit({"event": "error", "error": "Could not open any UDP socket for SADP discovery."})
                return

            safe_emit({
                "event": "start",
                "scan_id": scan_id,
                "stage": "sadp",
                "stage_label": "SADP Layer-2 · Broadcasting multicast probe",
                "total": int(round(listen_s * 10)),
                "checked": 0,
                "open_count": 0,
                "found_count": 0,
                "percent": 0.0,
                "elapsed_s": 0.0,
                "eta_s": listen_s,
                "message": (
                    f"Sending SADP multicast probes to {SADP_MULTICAST_GROUP}:{SADP_PORT} "
                    f"on {len(senders)} interface(s) ({', '.join(ip for ip, _ in senders)})…"
                    + (f" [{warnings[0]}]" if warnings else "")
                ),
            })

            def send_probes():
                packet = _build_sadp_probe()
                for _, sock in senders:
                    try:
                        sock.sendto(packet, (SADP_MULTICAST_GROUP, SADP_PORT))
                    except OSError:
                        pass

            send_probes()
            second_probe_sent = False
            discovered = {}
            last_emit = 0.0
            listen_weight = 75.0 if enrich_isapi else 100.0

            while True:
                if cancel_event.is_set():
                    cancelled = True
                    break
                elapsed = time.perf_counter() - t_start
                if elapsed >= listen_s:
                    break
                if not second_probe_sent and elapsed >= listen_s * 0.45:
                    second_probe_sent = True
                    send_probes()

                remain = max(0.05, min(0.15, listen_s - elapsed))
                try:
                    readable, _, _ = select.select(sockets, [], [], remain)
                except (OSError, ValueError):
                    break

                for rsock in readable:
                    while True:
                        try:
                            data, addr = rsock.recvfrom(65535)
                        except (BlockingIOError, OSError):
                            break
                        dev = parse_sadp_response(data, addr[0] if addr else "")
                        if not dev:
                            continue
                        dedupe_key = (dev.get("mac") or "").lower().replace("-", "").replace(":", "") or dev["ip"]
                        if dedupe_key in discovered:
                            continue
                        discovered[dedupe_key] = dev
                        now = time.perf_counter() - t_start
                        pct = round(min(listen_weight, (now / listen_s) * listen_weight), 1)
                        state_txt = "Inactive" if dev["activated"] is False else "Activated" if dev["activated"] is True else "Found"
                        safe_emit({
                            "event": "result",
                            "result": dev,
                            "stage": "sadp",
                            "stage_label": "SADP Layer-2 · Listening for replies",
                            "checked": int(round(now * 10)),
                            "total": int(round(listen_s * 10)),
                            "open_count": len(discovered),
                            "found_count": len(discovered),
                            "percent": pct,
                            "elapsed_s": round(now, 2),
                            "eta_s": round(max(0.0, listen_s - now), 1),
                            "message": f"SADP {state_txt}: {dev['ip']} ({dev['model'] or dev['mac'] or 'Hikvision'})",
                        })

                now = time.perf_counter() - t_start
                if now - last_emit >= 0.15:
                    last_emit = now
                    pct = round(min(listen_weight, (now / listen_s) * listen_weight), 1)
                    safe_emit({
                        "event": "progress",
                        "stage": "sadp",
                        "stage_label": "SADP Layer-2 · Listening for replies",
                        "checked": int(round(min(now, listen_s) * 10)),
                        "total": int(round(listen_s * 10)),
                        "open_count": len(discovered),
                        "found_count": len(discovered),
                        "percent": pct,
                        "elapsed_s": round(now, 2),
                        "eta_s": round(max(0.0, listen_s - now), 1),
                        "message": f"Listening on {SADP_MULTICAST_GROUP}:{SADP_PORT} — {len(discovered)} device(s) replied ({now:.1f}s / {listen_s:.1f}s)",
                    })

            results = sorted(discovered.values(), key=lambda x: ip_sort_key(x["ip"]))

            # Optional Stage 2: fetch deviceName via ISAPI for activated devices if credentials provided
            if enrich_isapi and results and not cancelled and not cancel_event.is_set():
                activated_devs = [d for d in results if d.get("activated") is not False]
                if activated_devs:
                    safe_emit({
                        "event": "stage",
                        "stage": "querying",
                        "stage_label": "Stage 2/2 · Reading device names (ISAPI)",
                        "checked": len(results),
                        "total": len(results),
                        "open_count": len(results),
                        "found_count": len(results),
                        "percent": 75.0,
                        "elapsed_s": round(time.perf_counter() - t_start, 2),
                        "eta_s": None,
                        "message": f"Enriching {len(activated_devs)} activated device(s) via ISAPI for camera names…",
                    })
                    done_q = 0
                    pool = concurrent.futures.ThreadPoolExecutor(max_workers=min(ISAPI_WORKERS_MAX, max(4, len(activated_devs))))
                    try:
                        fut_map = {}
                        for d in activated_devs:
                            dev_port = d.get("http_port") or 80
                            fut_map[pool.submit(
                                query_camera, d["ip"], username, password, "http", dev_port, isapi_timeout, insecure_tls
                            )] = d
                        for fut in concurrent.futures.as_completed(fut_map):
                            if cancel_event.is_set():
                                cancelled = True
                                break
                            dev = fut_map[fut]
                            info = fut.result()
                            done_q += 1
                            if info and info.get("status") == "Online":
                                dev["name"] = info.get("name") or dev.get("name", "")
                                dev["mac"] = info.get("mac") or dev.get("mac", "")
                                dev["model"] = info.get("model") or dev.get("model", "")
                                dev["firmware"] = info.get("firmware") or dev.get("firmware", "")
                                dev["serial"] = info.get("serial") or dev.get("serial", "")
                                dev["status"] = "Online"
                                dev["error"] = ""
                                msg = f"Verified {dev['name'] or dev['ip']} ({dev['ip']}) via ISAPI"
                            else:
                                # Keep SADP record intact, just attach helpful note
                                if info and info.get("error"):
                                    dev["error"] = info["error"]
                                msg = f"ISAPI skipped for {dev['ip']}: {info.get('status') if info else 'unreachable'}"
                            pct = round(75.0 + (done_q / len(activated_devs)) * 25.0, 1)
                            safe_emit({
                                "event": "result",
                                "result": dev,
                                "stage": "querying",
                                "stage_label": "Stage 2/2 · Reading device names (ISAPI)",
                                "checked": done_q,
                                "total": len(activated_devs),
                                "open_count": len(results),
                                "found_count": len(results),
                                "percent": pct,
                                "elapsed_s": round(time.perf_counter() - t_start, 2),
                                "eta_s": None,
                                "message": msg,
                            })
                    finally:
                        pool.shutdown(wait=False, cancel_futures=True)

            elapsed = round(time.perf_counter() - t_start, 2)
            inactive_cnt = sum(1 for d in results if d.get("activated") is False)
            online_cnt = sum(1 for d in results if d.get("status") in ("Online", "SADP · Activated", "SADP"))
            parts = [f"SADP finished in {elapsed:.1f}s", f"{len(results)} device(s) found"]
            if inactive_cnt:
                parts.append(f"{inactive_cnt} inactive")
            if warnings:
                parts.append(warnings[0])

            safe_emit({
                "event": "done",
                "cancelled": cancelled,
                "percent": round(min(100.0, (elapsed / listen_s) * listen_weight), 1) if cancelled else 100.0,
                "checked": len(results),
                "total": len(results),
                "open_count": len(results),
                "found_count": online_cnt,
                "elapsed_s": elapsed,
                "results": results,
                "message": "Scan cancelled." if cancelled else (" · ".join(parts) + "."),
            })
        except Exception as e:
            safe_emit({"event": "error", "error": str(e)})
        finally:
            for s in sockets:
                try:
                    s.close()
                except OSError:
                    pass
            with _CANCEL_LOCK:
                _CANCEL_EVENTS.pop(scan_id, None)

    def _scan_cancel(self):
        try:
            payload = self._read_json(8192)
            scan_id = str(payload.get("scan_id", "")).strip()
            cancelled = False
            with _CANCEL_LOCK:
                ev = _CANCEL_EVENTS.get(scan_id)
                if ev:
                    ev.set()
                    cancelled = True
            self._send_json({"ok": True, "cancelled": cancelled})
        except Exception as e:
            self._send_json({"error": str(e)}, 400)

    def _scan_stream(self):
        try:
            payload = self._read_json(65536)
            username = str(payload.get("username", ""))
            password = str(payload.get("password", ""))
            scheme = str(payload.get("scheme", "http")).lower()
            if scheme not in ("http", "https"):
                raise ValueError("Scheme must be http or https.")
            port = validate_port(payload.get("port"), scheme)
            probe_timeout = max(0.15, min(float(payload.get("probe_timeout", DEFAULT_PROBE_TIMEOUT)), 5.0))
            timeout = max(1.0, min(float(payload.get("timeout", DEFAULT_ISAPI_TIMEOUT)), 15.0))
            insecure_tls = bool(payload.get("insecure_tls", True))
            if not username or not password:
                raise ValueError("Enter the camera username and password.")
            hosts, targets = parse_target_list(payload.get("network", ""))
            scan_id = str(payload.get("scan_id", "") or uuid.uuid4().hex)[:64]
        except Exception as e:
            self._send_json({"error": str(e)}, 400)
            return

        cancel_event = threading.Event()
        with _CANCEL_LOCK:
            _CANCEL_EVENTS[scan_id] = cancel_event

        # Stream NDJSON progress events directly with no buffering
        self._headers(
            200,
            "application/x-ndjson; charset=utf-8",
            {"Connection": "close", "X-Accel-Buffering": "no"},
        )

        total = len(hosts)
        tcp_workers = min(TCP_WORKERS_MAX, max(16, total))
        t_start = time.perf_counter()

        results = []
        open_hosts = []
        found_count = 0
        error_count = 0
        non_hik_count = 0
        probed = 0
        queried = 0
        cancelled = False

        def safe_emit(obj):
            nonlocal cancelled
            try:
                self._emit_ndjson(obj)
                return True
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                cancel_event.set()
                cancelled = True
                return False

        try:
            safe_emit({
                "event": "start",
                "scan_id": scan_id,
                "stage": "probing",
                "stage_label": "Stage 1/2 · Checking reachable ports",
                "targets": targets,
                "total": total,
                "checked": 0,
                "open_count": 0,
                "queried": 0,
                "found_count": 0,
                "error_count": 0,
                "non_hik_count": 0,
                "percent": 0.0,
                "elapsed_s": 0.0,
                "eta_s": None,
                "scheme": scheme,
                "port": port,
                "probe_timeout": probe_timeout,
                "timeout": timeout,
                "tcp_workers": tcp_workers,
                "message": f"Starting fast TCP sweep on port {port} across {total} addresses ({tcp_workers} parallel workers)…",
            })

            # ---------------- Stage 1: Fast TCP port sweep (0% -> 70%)
            stage1_start = time.perf_counter()
            last_emit = 0.0
            pool = concurrent.futures.ThreadPoolExecutor(max_workers=tcp_workers)
            try:
                futures = {pool.submit(tcp_probe, ip, port, probe_timeout): ip for ip in hosts}
                for future in concurrent.futures.as_completed(futures):
                    if cancel_event.is_set():
                        cancelled = True
                        break
                    ip, is_open, rtt_ms = future.result()
                    probed += 1
                    if is_open:
                        open_hosts.append((ip, rtt_ms))

                    now = time.perf_counter()
                    should_emit = (
                        is_open
                        or probed == total
                        or total <= 64
                        or (now - last_emit) >= 0.05
                    )
                    if should_emit:
                        last_emit = now
                        s1_elapsed = now - stage1_start
                        rate = probed / s1_elapsed if s1_elapsed > 0 else 0
                        eta = round((total - probed) / rate, 1) if rate > 0 else None
                        pct = round((probed / total) * 70.0, 1)
                        msg = (
                            f"Probing {ip}:{port} — {probed}/{total} checked, "
                            f"{len(open_hosts)} open"
                        )
                        if is_open:
                            msg = f"Port {port} open at {ip} ({rtt_ms:.0f} ms) — {probed}/{total} checked"
                        if not safe_emit({
                            "event": "progress",
                            "stage": "probing",
                            "stage_label": "Stage 1/2 · Checking reachable ports",
                            "checked": probed,
                            "total": total,
                            "open_count": len(open_hosts),
                            "queried": 0,
                            "found_count": 0,
                            "error_count": 0,
                            "non_hik_count": 0,
                            "current_ip": ip,
                            "percent": pct,
                            "stage_percent": round((probed / total) * 100.0, 1),
                            "elapsed_s": round(now - t_start, 2),
                            "eta_s": eta,
                            "message": msg,
                        }):
                            break
            finally:
                pool.shutdown(wait=False, cancel_futures=True)

            if cancelled or cancel_event.is_set():
                elapsed = round(time.perf_counter() - t_start, 2)
                safe_emit({
                    "event": "done",
                    "cancelled": True,
                    "percent": round((probed / total) * 70.0, 1) if total else 0,
                    "checked": probed,
                    "total": total,
                    "open_count": len(open_hosts),
                    "queried": 0,
                    "found_count": 0,
                    "error_count": 0,
                    "non_hik_count": 0,
                    "elapsed_s": elapsed,
                    "results": [],
                    "message": f"Scan cancelled after checking {probed}/{total} addresses ({len(open_hosts)} open).",
                })
                return

            open_hosts.sort(key=lambda item: ip_sort_key(item[0]))
            open_total = len(open_hosts)

            if open_total == 0:
                elapsed = round(time.perf_counter() - t_start, 2)
                safe_emit({
                    "event": "done",
                    "cancelled": False,
                    "percent": 100.0,
                    "checked": probed,
                    "total": total,
                    "open_count": 0,
                    "queried": 0,
                    "found_count": 0,
                    "error_count": 0,
                    "non_hik_count": 0,
                    "elapsed_s": elapsed,
                    "results": [],
                    "message": f"Checked {probed} addresses in {elapsed:.1f}s. No hosts responded on {scheme.upper()} port {port}.",
                })
                return

            # ---------------- Stage 2: ISAPI deviceInfo on open ports (70% -> 100%)
            isapi_workers = min(ISAPI_WORKERS_MAX, max(4, open_total))
            stage2_start = time.perf_counter()
            safe_emit({
                "event": "stage",
                "stage": "querying",
                "stage_label": "Stage 2/2 · Querying camera info (ISAPI)",
                "checked": probed,
                "total": total,
                "open_count": open_total,
                "queried": 0,
                "found_count": 0,
                "error_count": 0,
                "non_hik_count": 0,
                "percent": 70.0,
                "stage_percent": 0.0,
                "elapsed_s": round(time.perf_counter() - t_start, 2),
                "eta_s": None,
                "message": f"Found {open_total} reachable host(s) on port {port}. Requesting /ISAPI/System/deviceInfo…",
            })

            rtt_map = {ip: rtt for ip, rtt in open_hosts}
            pool2 = concurrent.futures.ThreadPoolExecutor(max_workers=isapi_workers)
            try:
                futures2 = {
                    pool2.submit(
                        query_camera, ip, username, password, scheme, port, timeout, insecure_tls
                    ): ip
                    for ip, _ in open_hosts
                }
                for future in concurrent.futures.as_completed(futures2):
                    if cancel_event.is_set():
                        cancelled = True
                        break
                    res = future.result()
                    queried += 1
                    ip = res["ip"]
                    res["rtt_ms"] = rtt_map.get(ip)
                    results.append(res)

                    status = res.get("status", "")
                    if status == "Online":
                        found_count += 1
                        detail = f"Found {res.get('name') or res.get('model') or ip} ({ip})"
                    elif status == "Not Hikvision":
                        non_hik_count += 1
                        detail = f"Skipped {ip}: not a Hikvision ISAPI device"
                    else:
                        error_count += 1
                        detail = f"{ip}: {status}"

                    now = time.perf_counter()
                    s2_elapsed = now - stage2_start
                    rate = queried / s2_elapsed if s2_elapsed > 0 else 0
                    eta = round((open_total - queried) / rate, 1) if rate > 0 else None
                    pct = round(70.0 + (queried / open_total) * 30.0, 1)

                    if not safe_emit({
                        "event": "result",
                        "result": res,
                        "stage": "querying",
                        "stage_label": "Stage 2/2 · Querying camera info (ISAPI)",
                        "checked": probed,
                        "total": total,
                        "open_count": open_total,
                        "queried": queried,
                        "found_count": found_count,
                        "error_count": error_count,
                        "non_hik_count": non_hik_count,
                        "current_ip": ip,
                        "percent": pct,
                        "stage_percent": round((queried / open_total) * 100.0, 1),
                        "elapsed_s": round(now - t_start, 2),
                        "eta_s": eta,
                        "message": f"{detail} — {queried}/{open_total} queried",
                    }):
                        break
            finally:
                pool2.shutdown(wait=False, cancel_futures=True)

            results.sort(key=lambda x: ip_sort_key(x["ip"]))
            elapsed = round(time.perf_counter() - t_start, 2)

            if cancelled or cancel_event.is_set():
                safe_emit({
                    "event": "done",
                    "cancelled": True,
                    "percent": round(70.0 + (queried / open_total) * 30.0, 1),
                    "checked": probed,
                    "total": total,
                    "open_count": open_total,
                    "queried": queried,
                    "found_count": found_count,
                    "error_count": error_count,
                    "non_hik_count": non_hik_count,
                    "elapsed_s": elapsed,
                    "results": results,
                    "message": (
                        f"Scan cancelled. Checked {probed}/{total} addresses, "
                        f"queried {queried}/{open_total} open hosts — {found_count} cameras found."
                    ),
                })
            else:
                parts = [f"Checked {probed} addresses in {elapsed:.1f}s", f"{found_count} camera(s) online"]
                if error_count:
                    parts.append(f"{error_count} error(s)")
                if non_hik_count:
                    parts.append(f"{non_hik_count} non-Hikvision")
                safe_emit({
                    "event": "done",
                    "cancelled": False,
                    "percent": 100.0,
                    "checked": probed,
                    "total": total,
                    "open_count": open_total,
                    "queried": queried,
                    "found_count": found_count,
                    "error_count": error_count,
                    "non_hik_count": non_hik_count,
                    "elapsed_s": elapsed,
                    "results": results,
                    "message": " · ".join(parts) + ".",
                })
        except Exception as e:
            safe_emit({"event": "error", "error": str(e)})
        finally:
            with _CANCEL_LOCK:
                _CANCEL_EVENTS.pop(scan_id, None)

    def _configure_network(self):
        try:
            payload = self._read_json(131072)
            username = str(payload.get("username", ""))
            password = str(payload.get("password", ""))
            scheme = str(payload.get("scheme", "http")).lower()
            if scheme not in ("http", "https"):
                raise ValueError("Scheme must be http or https.")
            port = validate_port(payload.get("port"), scheme)
            timeout = max(2.0, min(float(payload.get("timeout", 6.0)), 15.0))
            insecure_tls = bool(payload.get("insecure_tls", True))
            mask = validate_netmask(payload.get("mask", ""))
            gateway = str(payload.get("gateway", "")).strip()
            if gateway:
                ipaddress.IPv4Address(gateway)
            cameras = payload.get("cameras", [])
            if not username or not password:
                raise ValueError("Enter the admin username and password.")
            if not isinstance(cameras, list) or not cameras:
                raise ValueError("No cameras selected.")
            if len(cameras) > 64:
                raise ValueError("Select 64 cameras or fewer per batch.")
            for c in cameras:
                ipaddress.IPv4Address(str(c.get("ip", "")))
                ipaddress.IPv4Address(str(c.get("new_ip", "")))

            results = []
            # Sequential on purpose: live, order-sensitive writes to physical devices.
            for c in cameras:
                results.append(
                    set_camera_network(
                        str(c["ip"]), username, password, scheme, port, timeout,
                        str(c["new_ip"]), mask, gateway, insecure_tls=insecure_tls,
                    )
                )
            self._send_json({"results": results})
        except Exception as e:
            self._send_json({"error": str(e)}, 400)

    def log_message(self, fmt, *args):
        if sys.stdout is not None:
            print("[local] " + fmt % args, flush=True)


def main():
    parser = argparse.ArgumentParser(description=f"{APP_NAME} — Local Hikvision camera discovery & config helper")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--open", action="store_true", help="Open the dashboard in the default browser once ready")
    args = parser.parse_args()

    server = LocalHTTPServer(("127.0.0.1", args.port), Handler)
    url = f"http://127.0.0.1:{args.port}"
    print(f"\n{APP_NAME} v{APP_VERSION} is running at {url}")
    print("Only this computer can access the local helper. Press Ctrl+C to stop.\n")

    if args.open:
        threading.Timer(0.25, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
