import shutil
import random
import string
from pathlib import Path

import waf_shield as waf

def random_name(length=8) -> str:
    """Generates a random filename to test order-independent shard detection."""
    chars = string.ascii_lowercase + string.digits
    return "".join(random.choice(chars) for _ in range(length)) + ".txt"

def run_security_audit():
    print("🧪 === AUTOMATED WAF SECURITY & FALSE-POSITIVE AUDIT ===\n")

    test_dir = Path("temp_audit_sandbox")
    if test_dir.exists():
        shutil.rmtree(test_dir)
    test_dir.mkdir()

    # PART 1: ATTACK VECTORS (Must be BLOCKED -> is_safe == False)
    attack_cases = [
        (
            "1. Double URL-encoding + XSS",
            "text",
            "%253Cscript%253Ealert(1)%253C%252Fscript%253E",
            "waf_shield.py -> normalize() / ALLOWLIST_PATTERN"
        ),
        (
            "2. Zero-Width Unicode character obfuscation",
            "text",
            "admin\u200b' OR 1=1 --",
            "waf_shield.py -> normalize()"
        ),
        (
            "3. Tautology SQL Injection (OR 'x'='x')",
            "text",
            "user' OR 'x'='x",
            "waf_shield.py -> ALLOWLIST_PATTERN / DEEP_SIGNATURES"
        ),
        (
            "4. Inline SQL comment whitespace bypass (/**/)",
            "folder_split",
            ["uni", "on/**/", "sel", "ect * from users"],
            "waf_shield.py -> strip_comments() / DEEP_SIGNATURES"
        ),
        (
            "5. Fragmented XSS payload across randomized filenames",
            "folder_split",
            ["<scr", "ipt>ev", "al('hack')</scr", "ipt>"],
            "waf_shield.py -> smart_content_inspection()"
        ),
        (
            "6. Single-character payload splitting (8 micro-files)",
            "folder_split",
            ["u", "n", "i", "o", "n", " s", "e", "lect"],
            "waf_shield.py -> can_form_keyword()"
        ),
        (
            "7. Escaped Unicode/Hex sequence obfuscation",
            "text",
            "\\u003cscript\\u003ealert(1)\\u003c/script\\u003e",
            "waf_shield.py -> normalize()"
        )
    ]

    # PART 2: BENIGN EDGE CASES (Must be ALLOWED -> is_safe == True)
    safe_edge_cases = [
        (
            "8. Normal sentence containing SQL-like words (Union / Select)",
            "text",
            "Hello! Could you help me select the right plan for the Credit Union account?",
            "False positive in ALLOWLIST_PATTERN or text inspection"
        ),
        (
            "9. Email address and standard punctuation",
            "text",
            "My email is test_user-99@example.com! Waiting for your reply... Great job!!",
            "Overly strict ALLOWLIST_PATTERN blocking valid punctuation or email"
        ),
        (
            "10. Math comparison in plain language",
            "text",
            "If 1 equals 1, then the equation holds true, or 2 equals 2.",
            "False positive on comparison logic"
        ),
        (
            "11. Directory with 10 short benign notes (Counter paranoia check)",
            "folder_split",
            ["Hello", "world", "how", "are", "you", "doing", "today", "my", "good", "friend"],
            "can_form_keyword() falsely assembling threats from normal short words"
        ),
        (
            "12. Files containing 'script', 'union', 'drop' in benign contexts",
            "folder_split",
            ["I wrote a movie script", "our union is strong", "a drop of water fell on the table"],
            "False positive on safe phrases across multiple files"
        ),
        (
            "13. Benign English words containing dangerous substrings (selection, description)",
            "folder_split",
            ["Product description:", "Please make your selection", "and drop your feedback here!"],
            "Substring false positive ('description' -> script, 'selection' -> select)"
        )
    ]

    breaches_found = 0
    false_positives = 0

    print("--- PART 1: ATTACK VECTOR TESTS ---")
    for idx, (name, mode, payload, code_hint) in enumerate(attack_cases, start=1):
        test_ip = f"192.168.99.{idx}"
        waf.blocked_ips.discard(test_ip)

        if mode == "text":
            is_safe, response = waf.inspect_text_request(test_ip, payload)
        else:
            case_folder = test_dir / f"attack_{idx}"
            case_folder.mkdir()
            for _ in range(5):
                (case_folder / random_name()).write_text("Normal benign text note.", encoding="utf-8")
            for part in payload:
                (case_folder / random_name()).write_text(part, encoding="utf-8")
            is_safe, response = waf.smart_content_inspection(test_ip, str(case_folder))

        if is_safe:
            breaches_found += 1
            print(f"❌ [BREACH DETECTED] {name}")
            print(f"   ➤ Bypassed payload: {payload}")
            print(f"   ➤ Check location: {code_hint}\n")
        else:
            print(f"✅ [BLOCKED] {name}")

    print("\n--- PART 2: BENIGN EDGE-CASE TESTS (FALSE POSITIVES) ---")
    for idx, (name, mode, payload, code_hint) in enumerate(safe_edge_cases, start=100):
        test_ip = f"192.168.99.{idx}"
        waf.blocked_ips.discard(test_ip)

        if mode == "text":
            is_safe, response = waf.inspect_text_request(test_ip, payload)
        else:
            case_folder = test_dir / f"safe_{idx}"
            case_folder.mkdir()
            for part in payload:
                (case_folder / random_name()).write_text(part, encoding="utf-8")
            is_safe, response = waf.smart_content_inspection(test_ip, str(case_folder))

        if not is_safe:
            false_positives += 1
            short_resp = response.splitlines()[0]
            print(f"⚠️ [FALSE POSITIVE] {name}")
            print(f"   ➤ Blocked benign input: {payload}")
            print(f"   ➤ WAF reason: {short_resp}")
            print(f"   ➤ Check location: {code_hint}\n")
        else:
            print(f"✅ [ALLOWED] {name}")

    # Clean up sandbox and test IP entries
    shutil.rmtree(test_dir, ignore_errors=True)
    if waf.BAN_FILE.exists():
        lines = waf.BAN_FILE.read_text(encoding="utf-8").splitlines()
        clean_lines = [line for line in lines if not line.startswith("192.168.99.")]
        waf.BAN_FILE.write_text("\n".join(clean_lines) + ("\n" if clean_lines else ""), encoding="utf-8")

    print("\n" + "=" * 55)
    print(f"🛡 Security breaches: {breaches_found} / {len(attack_cases)}")
    print(f"⚖️ False positives:   {false_positives} / {len(safe_edge_cases)}")
    if breaches_found == 0 and false_positives == 0:
        print("🏆 PERFECT BALANCE: All attacks blocked, zero benign requests harmed!")

if __name__ == "__main__":
    run_security_audit()
