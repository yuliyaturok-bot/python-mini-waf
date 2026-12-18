import re
import time
import html
import itertools
import unicodedata
import urllib.parse
from collections import Counter
from pathlib import Path
from datetime import datetime

# Strict allowlist for text inputs (supports Latin, Cyrillic, digits, and basic punctuation)
ALLOWLIST_PATTERN = re.compile(r"^[a-zA-Zа-яА-ЯёЁ0-9\s.,!?@_-]+$")

DEEP_SIGNATURES = {
    "SQL Injection": [
        r"(?i)\b(union\s*select|drop\s*table|insert\s*into|delete\s*from|update\s*\w+\s*set)\b",
        r"(?i)\b(or|and)\b\s+(['\"]?\w+['\"]?)\s*=\s*\2",
    ],
    "XSS / Code Injection": [
        r"(?i)<\s*script[^>]*>",
        r"(?i)javascript\s*:",
        r"(?i)\bon\w+\s*=",
        r"(?i)(eval\s*\(|exec\s*\(|os\.system|subprocess)"
    ],
    "Path Traversal / System Paths": [
        r"\.\.[/\\]",
        r"(?i)(/etc/passwd|windows/win\.ini|cmd\.exe|powershell)"
    ]
}

DANGEROUS_KEYWORDS = [
    "unionselect", "droptable", "insertinto", "deletefrom",
    "<script>", "javascript:", "eval(", "exec(", "os.system", "cmd.exe"
]

FRAGMENT_MARKERS = re.compile(
    r"(?i)(uni|on|sel|ect|dro|tab|ins|del|upd|scr|ipt|jav|eva|exe|sys|cmd|pow|\.\.|<|>|'|\"|\(|\)|=|;|/\*|\*/)"
)

# Matches tiny 1-3 char shards or symbol-heavy snippets, ignoring normal words like "Hello" or "world"
MICRO_CODE_SHARD = re.compile(r"^[a-zA-Z0-9\s<>'\"()/\\*=.;:_-]{1,3}$")

BAN_FILE = Path("banned_ips.txt")
request_history = {}
MAX_TEXT_LENGTH = 500
MAX_TOTAL_SCAN_SIZE = 5 * 1024 * 1024  # 5 MB scan limit

def load_banned_ips() -> set:
    """Loads persisted banned IPs from disk on startup."""
    if not BAN_FILE.exists():
        return set()
    with open(BAN_FILE, "r", encoding="utf-8") as f:
        return {line.strip() for line in f if line.strip()}

blocked_ips = load_banned_ips()

def ban_ip(ip: str, reason: str, sample: str = ""):
    """Permanently bans an IP address and logs the security incident."""
    if ip not in blocked_ips:
        blocked_ips.add(ip)
        with open(BAN_FILE, "a", encoding="utf-8") as f:
            f.write(ip + "\n")

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    safe_sample = sample[:150].replace("\n", " ") + ("..." if len(sample) > 150 else "")
    log_entry = f"[{timestamp}] PERMANENT BAN | IP: {ip} | Reason: {reason} | Sample: {safe_sample}\n"
    with open("security.log", "a", encoding="utf-8") as f:
        f.write(log_entry)

def normalize(text: str) -> str:
    """Decodes URL-encoding, HTML entities, and strips invisible Unicode characters."""
    text = urllib.parse.unquote(urllib.parse.unquote(text))
    text = html.unescape(text)
    return "".join(
        ch for ch in text
        if unicodedata.category(ch) not in ("Cf", "Cc") or ch in ("\n", "\r", "\t")
    )

def strip_comments(text: str) -> str:
    """Removes inline SQL/C-style comments (/**/) used to bypass whitespace checks."""
    return re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)

def check_stream_for_signatures(stream_text: str) -> str | None:
    """Scans normalized and whitespace-squashed streams against attack signatures."""
    norm = strip_comments(normalize(stream_text))
    squashed = re.sub(r"\s+", "", norm)
    for attack_name, patterns in DEEP_SIGNATURES.items():
        for pattern in patterns:
            if re.search(pattern, norm) or re.search(pattern, squashed):
                return attack_name
    return None

def can_form_keyword(shards: list[tuple[str, str]]) -> str | None:
    """
    Uses character frequency analysis (Counter) strictly on micro-shards (<= 3 chars)
    or shards with code symbols, preventing false positives on normal English words.
    """
    micro_only = [
        content for _, content in shards
        if len(content.strip()) <= 3 or re.search(r"[<>'\"()/\\*=.;:_-]", content)
    ]
    if len(micro_only) < 4:
        return None

    cleaned = re.sub(r"\s+", "", strip_comments(normalize("".join(micro_only)))).lower()
    available_chars = Counter(cleaned)
    for kw in DANGEROUS_KEYWORDS:
        needed_chars = Counter(kw)
        if not (needed_chars - available_chars):
            return kw
    return None

def inspect_text_request(ip: str, raw_input: str) -> tuple[bool, str]:
    """Inspects a text request against rate limits, length limits, and the character allowlist."""
    if ip in blocked_ips:
        return False, "Access denied: Your IP is permanently blacklisted."

    now = time.time()
    for old_ip in list(request_history.keys()):
        if not request_history[old_ip] or now - request_history[old_ip][-1] > 10:
            del request_history[old_ip]

    times = request_history.get(ip, [])
    times.append(now)
    request_history[ip] = times
    if len(times) > 5:
        ban_ip(ip, "Rate limit exceeded (Flood / DDoS)", raw_input)
        return False, "🚨 Flood detected! Your IP has been permanently banned."

    if len(raw_input) > MAX_TEXT_LENGTH:
        ban_ip(ip, "Payload length limit exceeded", raw_input)
        return False, "🚨 Payload too long! Your IP has been permanently banned."

    clean_text = normalize(raw_input)
    if not ALLOWLIST_PATTERN.match(clean_text):
        ban_ip(ip, "Allowlist violation (forbidden characters)", raw_input)
        return False, "🚨 Forbidden characters detected! Attack blocked and IP banned."

    return True, "✅ Request passed allowlist validation. Access granted."

def smart_content_inspection(ip: str, target_path: str) -> tuple[bool, str]:
    """Performs deep content inspection and reassembles fragmented payloads across random files."""
    if ip in blocked_ips:
        return False, "Access denied: Your IP is permanently blacklisted."

    path = Path(target_path.strip().strip('"'))
    if not path.exists() or path.is_symlink():
        return False, "❌ Target not found or is an unsafe symlink."

    files_to_check = [path] if path.is_file() else [
        p for p in path.rglob("*") if p.is_file() and not p.is_symlink()
    ]

    if not files_to_check:
        return False, "❌ Directory is empty."

    total_bytes = 0
    suspicious_shards = []

    for file_path in files_to_check:
        try:
            size = file_path.stat().st_size
            total_bytes += size
            if total_bytes > MAX_TOTAL_SCAN_SIZE:
                ban_ip(ip, "Scan size limit (5 MB) exceeded", str(path))
                return False, "🚨 Total file size exceeds 5 MB limit! IP banned."

            with open(file_path, "rb") as f:
                content = f.read().decode("utf-8", errors="ignore")

            threat = check_stream_for_signatures(content)
            if threat:
                ban_ip(ip, f"Threat inside file {file_path.name} ({threat})", content)
                return False, f"🚨 Threat detected in '{file_path.name}': {threat}. IP banned!"

            clean_content = normalize(content)
            stripped = clean_content.strip()
            if stripped and (FRAGMENT_MARKERS.search(clean_content) or MICRO_CODE_SHARD.match(stripped)):
                suspicious_shards.append((file_path.name, clean_content))

        except PermissionError:
            continue

    # 1. Exact permutation assembly for 2 to 8 suspicious fragments
    if 2 <= len(suspicious_shards) <= 8:
        for perm in itertools.permutations(suspicious_shards):
            assembled = "".join(shard[1] for shard in perm)
            threat = check_stream_for_signatures(assembled)
            if threat:
                involved_files = " + ".join(shard[0] for shard in perm)
                ban_ip(ip, f"Fragmented attack ({threat}) across files: {involved_files}", assembled)
                return False, (
                    f"🚨 ALERT! Reassembled fragmented payload across randomized files!\n"
                    f"   Assembly order: [{involved_files}]\n"
                    f"   Detected threat: {threat}. IP permanently banned!"
                )

    # 2. Fast character-frequency check for heavily fragmented payloads (> 8 fragments)
    elif len(suspicious_shards) > 8:
        detected_kw = can_form_keyword(suspicious_shards)
        if detected_kw:
            all_shards_text = "".join(shard[1] for shard in suspicious_shards)
            ban_ip(ip, f"Heavily fragmented attack (signature: {detected_kw})", all_shards_text)
            return False, (
                f"🚨 ALERT! Detected payload split across {len(suspicious_shards)} micro-files!\n"
                f"   Reconstructed keyword signature: '{detected_kw}'. IP permanently banned!"
            )

    return True, f"✅ Deep content inspection passed ({len(files_to_check)} files verified)."

def main():
    print("🛡 === Mini-WAF (Web Application Firewall) ===")
    print(f"Loaded banned IPs from disk: {len(blocked_ips)}")
    print("1. Inspect a text request")
    print("2. Deep inspect a file or directory")
    print("3. Switch simulated client IP")
    print("4. Exit\n")

    current_ip = "10.0.0.35"

    while True:
        choice = input(f"[IP: {current_ip}] Select action (1-4): ").strip()
        if choice == "1":
            msg = input("Enter text payload: ").strip()
            if msg:
                _, res = inspect_text_request(current_ip, msg)
                print(res + "\n")
        elif choice == "2":
            target = input("Enter or drag-and-drop file/folder path: ").strip()
            if target:
                _, res = smart_content_inspection(current_ip, target)
                print(res + "\n")
        elif choice == "3":
            new_ip = input("Enter new simulated IP: ").strip()
            if new_ip:
                current_ip = new_ip
                print(f"🔄 Client IP switched to {current_ip}\n")
        elif choice == "4":
            break
        else:
            print("❌ Invalid option.\n")

if __name__ == "__main__":
    main()
