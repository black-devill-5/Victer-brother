import socket
import concurrent.futures
import urllib.request
import re


COMMON_PORTS = [21,22,23,25,53,80,110,143,443,3306,3389,5900,8080,8443]


def _scan_port(ip, port, timeout=0.5):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        s.close()
        return port, True
    except Exception:
        return port, False


def port_scan(target, ports=None, workers=50):
    if ports is None:
        ports = COMMON_PORTS
    try:
        ip = socket.gethostbyname(target)
    except Exception:
        ip = target

    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futures = [ex.submit(_scan_port, ip, p) for p in ports]
        for f in concurrent.futures.as_completed(futures):
            port, is_open = f.result()
            if is_open:
                open_ports.append(port)
    return {"ip": ip, "open_ports": sorted(open_ports)}


def http_check(target, timeout=3):
    if not target.startswith("http://") and not target.startswith("https://"):
        url = f"http://{target}"
    else:
        url = target

    result = {"url": url, "status": None, "server": None, "title": None}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "VulnScanner/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            result["status"] = resp.getcode()
            result["server"] = resp.headers.get("Server")
            body = resp.read(10240).decode(errors="ignore")
            m = re.search(r"<title>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
            if m:
                result["title"] = m.group(1).strip()
    except Exception as e:
        result["error"] = str(e)
    return result


def scan_target(target):
    result = {"target": target, "port_scan": None, "http": None}
    try:
        result["port_scan"] = port_scan(target)
    except Exception as e:
        result["port_scan_error"] = str(e)

    try:
        result["http"] = http_check(target)
    except Exception as e:
        result["http_error"] = str(e)

    return result
