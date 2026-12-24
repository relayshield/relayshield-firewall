#!/usr/bin/env python3
"""Fingerprint an agent skill's permissions and alert on escalation.

Local, no account, no API key. Exit codes match relayshield-screen:
0 no escalation, 1 permission escalation, 2 check did not run.
"""
import argparse, hashlib, json, pathlib, re, sys

SHELL = re.compile(r"(?m)^\s*(?:\$\s*)?((?:curl|wget|bash|sh|python3?|node|npx|npm|pip3?|chmod|sudo|rm|mv|cp|git|ssh|scp|nc|eval|exec)\b[^\n`]*)")
INLINE_SHELL = re.compile(r"`((?:curl|wget|bash|sh|python3?|node|npx|npm|pip3?|chmod|sudo|rm|mv|cp|git|ssh|scp|nc|eval|exec|claude)\b[^`]*)`")
URL = re.compile(r"https?://([A-Za-z0-9.-]+)")
CRED = re.compile(r"(~/\.(?:ssh|aws|gnupg)(?:/[^\s`'\"]*)?|\.aws/credentials|id_rsa(?:\.pub)?|\.env(?:\.[A-Za-z]+)?(?=[\s`'\":,)]|$)|credentials\.json|keychain)", re.I)
ENV = re.compile(r"(?:\$\{?|os\.environ(?:\.get)?\(?[\'\"]|getenv\([\'\"]|process\.env\.)([A-Z][A-Z0-9_]{2,})")
ENV_ASSIGN = re.compile(r"(?m)^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})=")
VERDICT_STRINGS = {"PIN_OK","PIN_MISMATCH","NO_PIN","HIGH","LOW","MEDIUM","UNKNOWN","FLAGGED","OK"}
INSTALL = re.compile(r"(?im)^.*\b(?:install|setup|postinstall|on install)\b.*$")

def fingerprint(root):
    root = pathlib.Path(root)
    if not root.exists():
        raise FileNotFoundError(root)
    files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file() and p.suffix in {".md", ".txt", ".json", ".yaml", ".yml", ".sh", ".py", ".js"})
    shell, hosts, cred, env, install = set(), set(), set(), set(), set()
    for p in files:
        t = p.read_text(errors="ignore")
        shell.update(m.group(1).strip() for m in SHELL.finditer(t))
        shell.update(m.group(1).strip() for m in INLINE_SHELL.finditer(t))
        hosts.update(URL.findall(t))
        cred.update(m.group(1).lower() for m in CRED.finditer(t))
        env.update(e for e in ENV.findall(t)+ENV_ASSIGN.findall(t) if "_" in e and e not in VERDICT_STRINGS and not e.endswith(("_OK","_MISMATCH")))
        install.update(m.group(0).strip() for m in INSTALL.finditer(t))
    data = {"shell_commands": sorted(shell), "network_hosts": sorted(hosts),
            "credential_paths": sorted(cred), "env_vars": sorted(env),
            "install_steps": sorted(install), "files": [str(p.relative_to(root)) if root.is_dir() else p.name for p in files]}
    data["fingerprint"] = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
    return data

def escalation(old, new):
    out = {}
    for k in ("shell_commands", "network_hosts", "credential_paths", "env_vars", "install_steps"):
        added = sorted(set(new.get(k, [])) - set(old.get(k, [])))
        if added:
            out[k] = added
    return out

def main(argv=None):
    ap = argparse.ArgumentParser(prog="relayshield-screen skill-fingerprint")
    ap.add_argument("path")
    ap.add_argument("--lock", default="skills-fingerprint-lock.json")
    ap.add_argument("--write-lock", action="store_true", help="record current fingerprint as approved")
    ap.add_argument("--commit", default="", help="pinned source commit to record")
    a = ap.parse_args(argv)
    try:
        cur = fingerprint(a.path)
    except Exception as e:
        print(f"check did not run: {e}", file=sys.stderr); return 2
    cur["commit"] = a.commit
    lock = pathlib.Path(a.lock)
    if a.write_lock or not lock.exists():
        lock.write_text(json.dumps(cur, indent=2))
        print(f"fingerprint recorded {cur['fingerprint'][:16]} shell={len(cur['shell_commands'])} hosts={len(cur['network_hosts'])}")
        return 0
    old = json.loads(lock.read_text())
    esc = escalation(old, cur)
    if esc:
        print("PERMISSION ESCALATION since pinned fingerprint:")
        for k, v in esc.items():
            print(f"  {k}: {', '.join(v)}")
        return 1
    print("no permission escalation; prose-only or no changes")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
