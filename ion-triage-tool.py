#!/usr/bin/env python3
"""
ioc_triage_ultimate.py - Ultimate IOC triage tool
Supports: domain, URL, IP, file, hash
Combines offline analysis + optional API enrichment
"""
import argparse
import ipaddress
import json
import re
import socket
import hashlib
import os
import sys
from urllib.parse import urlparse
import base64
import requests
from rich.console import Console
from rich.table import Table
from rich.text import Text

# Optional libraries
try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

console = Console()

# -----------------------------
# Load API keys (config.json or env)
# -----------------------------
CONFIG_FILE = "config.json"
API_KEYS = {"abuseipdb": None, "virustotal": None, "urlscan": None}

if os.path.exists(CONFIG_FILE):
    with open(CONFIG_FILE) as f:
        config = json.load(f)
        API_KEYS["abuseipdb"] = config.get("ABUSEIPDB_API_KEY")
        API_KEYS["virustotal"] = config.get("VIRUSTOTAL_API_KEY")
        API_KEYS["urlscan"] = config.get("URLSCAN_API_KEY")
else:
    API_KEYS["abuseipdb"] = os.getenv("ABUSEIPDB_API_KEY")
    API_KEYS["virustotal"] = os.getenv("VIRUSTOTAL_API_KEY")
    API_KEYS["urlscan"] = os.getenv("URLSCAN_API_KEY")

# -----------------------------
# Helper functions
# -----------------------------
def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except:
        return False

def is_hash(s):
    s = s.lower()
    if re.fullmatch(r'[0-9a-f]{32}', s): return 'md5'
    if re.fullmatch(r'[0-9a-f]{40}', s): return 'sha1'
    if re.fullmatch(r'[0-9a-f]{64}', s): return 'sha256'
    return None

def is_url(s):
    try:
        p = urlparse(s)
        return p.scheme in ('http','https') and p.netloc != ''
    except:
        return False

def guess_type(ind):
    if os.path.exists(ind) and os.path.isfile(ind):
        return 'file'
    if is_url(ind):
        return 'url'
    if is_ip(ind):
        return 'ip'
    if is_hash(ind):
        return 'hash'
    if re.match(r'^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$', ind):
        return 'domain'
    return 'unknown'

# -----------------------------
# Local analysis
# -----------------------------
def whois_lookup(name):
    if not WHOIS_AVAILABLE:
        return {"whois": False, "note": "WHOIS unavailable (python-whois not installed)"}
    try:
        w = whois.whois(name)
        return {"whois": True, "raw": str(w)}
    except Exception as e:
        return {"whois": False, "error": str(e)}

def dns_lookup(domain):
    if not DNS_AVAILABLE:
        return {"note": "DNS unavailable (dnspython not installed)"}
    out = {}
    for record in ['A', 'MX', 'NS', 'TXT']:
        try:
            answers = dns.resolver.resolve(domain, record, lifetime=3)
            out[record] = [r.to_text() for r in answers]
        except Exception as e:
            out[f"{record}_error"] = str(e)
    return out

def http_check(url):
    r = {"reachable": False}
    try:
        resp = requests.get(url, timeout=7, allow_redirects=True)
        r['reachable'] = True
        r['status_code'] = resp.status_code
        r['content_type'] = resp.headers.get('Content-Type','')
        r['final_url'] = resp.url

        # Try to extract title
        m = re.search(r'<title>(.+?)</title>', resp.text, re.I|re.S)
        if m:
            r['title'] = m.group(1).strip()

        body = resp.text.lower()
        # Smarter heuristics: only flag if keywords appear in forms
        if ('<form' in body) and any(k in body for k in ['login','sign in','bank']):
            r.setdefault('heuristics', []).append('suspicious-form-keywords')
        if resp.status_code >= 400:
            r.setdefault('heuristics', []).append('error-status')
    except requests.exceptions.RequestException as e:
        r['error'] = f"HTTP request failed: {e}"
    return r

def resolve_ip_reverse(ip):
    try:
        name = socket.gethostbyaddr(ip)[0]
        return {"reverse_dns": name}
    except Exception as e:
        return {"reverse_dns_error": str(e)}

def compute_file_hashes(path):
    hashes = {}
    def compute_file_hashes(path):
    hashes = {
        'md5': hashlib.md5(),
        'sha1': hashlib.sha1(),
        'sha256': hashlib.sha256()
    }
    try:
        with open(path, 'rb') as f:
            while chunk := f.read(8192):  # 8 KB chunks
                for h in hashes.values():
                    h.update(chunk)
        # convert to hex
        for k in hashes:
            hashes[k] = hashes[k].hexdigest()
        return hashes
    except Exception as e:
        return {"error": str(e)}
    return hashes

# -----------------------------
# API enrichment
# -----------------------------
def check_abuseipdb(ip):
    key = API_KEYS['abuseipdb']
    if not key: return None
    url = "https://api.abuseipdb.com/api/v2/check"
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    headers = {"Key": key, "Accept": "application/json"}
    try:
        data = requests.get(url, headers=headers, params=params, timeout=10).json()
        return data['data']
    except:
        return None

def check_virustotal(ind):
    key = API_KEYS['virustotal']
    if not key:
        return {"error": "VirusTotal API key not set"}
    headers = {"x-apikey": key}
    try:
        if is_hash(ind):
            url = f"https://www.virustotal.com/api/v3/files/{ind}"
        elif ind.startswith("http"):
            enc = base64.urlsafe_b64encode(ind.encode()).decode().strip("=")
            url = f"https://www.virustotal.com/api/v3/urls/{enc}"
        else:
            url = f"https://www.virustotal.com/api/v3/domains/{ind}"
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 429:
            return {"error": "VirusTotal rate limit exceeded"}
        response.raise_for_status()  # raises HTTPError for other bad responses
        data = response.json()
        return data.get("data", {}).get("attributes", {})
    except requests.exceptions.RequestException as e:
        return {"error": f"VirusTotal request failed: {e}"}

def check_urlscan(url):
    key = API_KEYS['urlscan']
    if not key: return None
    try:
        headers = {"API-Key": key, "Content-Type": "application/json"}
        payload = {"url": url, "visibility": "private"}
        data = requests.post("https://urlscan.io/api/v1/scan/", headers=headers, json=payload, timeout=10).json()
        return data
    except:
        return None

# -----------------------------
# Scoring
# -----------------------------
def score_from_evidence(evidence):
    score = 0
    weight = 0

    # --- HTTP heuristics ---
    http = evidence.get('http',{})
    if http.get('reachable'):
        weight += 1
        if 'suspicious-keywords' in http.get('heuristics',[]):
            score += 0.8
            weight += 1
        if http.get('status_code',200) >= 400:
            score += 0.3
            weight += 0.5

    # --- DNS checks ---
    dns = evidence.get('dns',{})
    if dns.get('A'):
        weight += 1

    # --- WHOIS checks ---
    who = evidence.get('whois',{})
    if not who.get('whois',True):
        score += 0.2
        weight += 0.5
    else:
        raw = who.get('raw','').lower()
        if 'privacy' in raw or 'redacted' in raw:
            score += 0.2
            weight += 0.5

    # --- VirusTotal API ---
    vt = evidence.get('virustotal')
    if vt:
        stats = vt.get('last_analysis_stats', {})
        malicious_count = stats.get('malicious', 0)
        suspicious_count = stats.get('suspicious', 0)
        if malicious_count > 0:
            score += 1.0
            weight += 1
        elif suspicious_count > 0:
            score += 0.5
            weight += 1

    # --- AbuseIPDB API ---
    abuse = evidence.get('abuseipdb')
    if abuse:
        confidence = abuse.get('abuseConfidenceScore', 0)
        if confidence >= 50:
            score += 1.0
            weight += 1
        elif confidence >= 25:
            score += 0.5
            weight += 1

    if weight == 0:
        return 0.0
    return round(min(1.0, score/weight),3)

# -----------------------------
# Triage logic
# -----------------------------
def triage(ind):
    t = guess_type(ind)
    result = {"indicator": ind, "type": t, "evidence": {}}

    # Local analysis
    if t == 'domain':
        result['evidence']['dns'] = dns_lookup(ind)
        result['evidence']['whois'] = whois_lookup(ind)
        result['evidence']['http'] = http_check("http://" + ind)
    elif t == 'url':
        result['evidence']['http'] = http_check(ind)
        parsed = urlparse(ind)
        domain = parsed.hostname
        if domain:
            result['evidence']['dns'] = dns_lookup(domain)
            result['evidence']['whois'] = whois_lookup(domain)
    elif t == 'ip':
        result['evidence']['reverse'] = resolve_ip_reverse(ind)
        result['evidence']['whois'] = whois_lookup(ind)
    elif t == 'file':
        result['evidence']['hashes'] = compute_file_hashes(ind)
    elif t == 'hash':
        result['evidence']['hash'] = ind

    # API enrichment
    if t == 'ip':
        api_abuse = check_abuseipdb(ind)
        if api_abuse: result['evidence']['abuseipdb'] = api_abuse
    api_vt = check_virustotal(ind)
    if api_vt: result['evidence']['virustotal'] = api_vt
    if t == 'url': result['evidence']['urlscan'] = check_urlscan(ind)

    # Confidence & verdict
    result['confidence'] = score_from_evidence(result['evidence'])
    if result['confidence'] >= 0.7: result['verdict'] = 'malicious'
    elif result['confidence'] >= 0.4: result['verdict'] = 'suspicious'
    else: result['verdict'] = 'benign/unknown'
    return result

# -----------------------------
# Output
# -----------------------------
def print_result(r):
    console.print(f"\n[bold cyan]Indicator:[/bold cyan] {r['indicator']}  (type: {r['type']})")
    vstyle = "green"
    if r['verdict'] == 'malicious': vstyle = "bold red"
    elif r['verdict'] == 'suspicious': vstyle = "bold yellow"
    vtext = Text(r['verdict'], style=vstyle)
    console.print(f"[bold cyan]Verdict:[/bold cyan] ", vtext, f" [bold cyan]Confidence:[/bold cyan] {r['confidence']}")

# -----------------------------
# Main
# -----------------------------
console.print("[bold cyan]Enter indicators (domain, IP, URL, file hash) separated by commas:[/bold cyan]")
# Prompt user and clean input
console.print("[bold cyan]Enter indicators (domain, IP, URL, file hash) separated by commas:[/bold cyan]")
user_input = input()

# Split, strip, remove empty/unprintable entries
indicators = []
for i in user_input.split(","):
    clean_i = i.strip()
    if clean_i and all(c.isprintable() for c in clean_i):
        indicators.append(clean_i)

# Optional: validate format (basic)
valid_indicators = []
for ind in indicators:
    if is_ip(ind) or is_url(ind) or re.match(r'^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$', ind) or is_hash(ind):
        valid_indicators.append(ind)
    else:
        console.print(f"[yellow]Warning: skipped invalid indicator '{ind}'[/yellow]")

indicators = valid_indicators

table = Table(title="IOC Triage Results")
table.add_column("Indicator", style="green")
table.add_column("Type", style="cyan")
table.add_column("Verdict", style="red")
table.add_column("Confidence", style="blue")

for ind in indicators:
    res = triage(ind)
    table.add_row(res['indicator'], res['type'], res['verdict'], str(res['confidence']))

console.print(table)
