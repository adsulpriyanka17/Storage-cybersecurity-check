import os
import sys
import json
import psutil
import subprocess
import shutil
from datetime import datetime, timedelta
import stat
import requests


def get_partitions():
    parts = []
    for p in psutil.disk_partitions(all=False):
        try:
            usage = psutil.disk_usage(p.mountpoint)
        except Exception:
            usage = None
        parts.append({
            "device": p.device,
            "mountpoint": p.mountpoint,
            "fstype": p.fstype,
            "opts": p.opts,
            "usage": {
                "total": usage.total if usage else None,
                "used": usage.used if usage else None,
                "free": usage.free if usage else None,
                "percent": usage.percent if usage else None,
            },
        })
    return parts


def check_free_space(partitions, threshold_percent=10):
    low = []
    for p in partitions:
        percent = p.get("usage", {}).get("percent")
        if percent is None:
            continue
        if 100 - percent < threshold_percent:
            low.append({"mountpoint": p["mountpoint"], "free_percent": 100 - percent})
    return low


def find_large_files(paths, size_threshold_bytes=500 * 1024 * 1024, max_results=50):
    results = []
    for path in paths:
        if not os.path.exists(path):
            continue
        for root, dirs, files in os.walk(path):
            for f in files:
                try:
                    fp = os.path.join(root, f)
                    st = os.stat(fp)
                    if st.st_size >= size_threshold_bytes:
                        results.append({"path": fp, "size": st.st_size})
                        if len(results) >= max_results:
                            return sorted(results, key=lambda x: -x["size"])
                except Exception:
                    continue
    return sorted(results, key=lambda x: -x["size"])[:max_results]


def find_old_files(paths, days_threshold=365, max_results=200):
    cutoff = datetime.now().timestamp() - days_threshold * 24 * 3600
    results = []
    for path in paths:
        if not os.path.exists(path):
            continue
        for root, dirs, files in os.walk(path):
            for f in files:
                try:
                    fp = os.path.join(root, f)
                    st = os.stat(fp)
                    if st.st_mtime <= cutoff:
                        results.append({"path": fp, "mtime": st.st_mtime})
                        if len(results) >= max_results:
                            return sorted(results, key=lambda x: x["mtime"])[:max_results]
                except Exception:
                    continue
    return sorted(results, key=lambda x: x["mtime"])[:max_results]


def windows_bitlocker_status():
    if shutil.which("manage-bde") is None:
        return {"available": False, "notes": "manage-bde not found"}
    try:
        out = subprocess.check_output(["manage-bde", "-status"], stderr=subprocess.STDOUT, text=True, shell=False)
    except Exception as e:
        return {"available": True, "error": str(e)}
    drives = {}
    cur_drive = None
    for line in out.splitlines():
        line = line.strip()
        if line.endswith(":") and len(line) <= 3:
            cur_drive = line.rstrip(":")
            drives[cur_drive] = {}
        elif cur_drive and ":" in line:
            k, v = line.split(":", 1)
            drives[cur_drive][k.strip()] = v.strip()
    return {"available": True, "drives": drives}


def find_world_writable_unix(paths, max_results=200):
    results = []
    for path in paths:
        if not os.path.exists(path):
            continue
        for root, dirs, files in os.walk(path):
            for name in dirs + files:
                try:
                    fp = os.path.join(root, name)
                    mode = os.stat(fp).st_mode
                    if mode & stat.S_IWOTH:
                        results.append({"path": fp, "mode": oct(mode)})
                        if len(results) >= max_results:
                            return results
                except Exception:
                    continue
    return results


class OntapClient:
    def __init__(self, host, user=None, password=None, verify=True):
        self.base = host.rstrip("/")
        if not self.base.startswith("http"):
            self.base = "https://" + self.base
        self.auth = (user, password) if user else None
        self.verify = verify

    def get(self, path, params=None):
        url = self.base + path
        try:
            r = requests.get(url, auth=self.auth, params=params, verify=self.verify, timeout=10)
            r.raise_for_status()
            try:
                return r.json()
            except Exception:
                return {"raw": r.text}
        except Exception as e:
            return {"error": str(e)}


def ontap_check_encryption(client: OntapClient):
    # Query volumes and report encryption status if available
    res = client.get('/api/storage/volumes')
    vols = []
    if isinstance(res, dict) and 'error' in res:
        return res
    items = res.get('records') if isinstance(res, dict) else []
    for v in items:
        vols.append({
            'name': v.get('name'),
            'encrypted': v.get('encrypted', v.get('is_encrypted'))
        })
    return {'available': True, 'volumes': vols}


def ontap_check_snapshot_policy(client: OntapClient):
    res = client.get('/api/snapshot/policies')
    if isinstance(res, dict) and 'error' in res:
        return res
    policies = res.get('records') if isinstance(res, dict) else []
    return {'available': True, 'policies': policies}


def ontap_check_accounts(client: OntapClient, days_threshold=365):
    res = client.get('/api/credentials/users')
    if isinstance(res, dict) and 'error' in res:
        return res
    users = []
    for u in (res.get('records') or []):
        users.append({'name': u.get('username') or u.get('name'), 'last_login': u.get('last_login')})
    return {'available': True, 'users': users}


def ontap_check_smb_signing(client: OntapClient):
    res = client.get('/api/protocols/smb/settings')
    if isinstance(res, dict) and 'error' in res:
        return res
    return {'available': True, 'settings': res}


def ontap_check_nfs(client: OntapClient):
    res = client.get('/api/protocols/nfs/settings')
    if isinstance(res, dict) and 'error' in res:
        return res
    return {'available': True, 'settings': res}


def ontap_check_audit(client: OntapClient):
    res = client.get('/api/logging/audit')
    if isinstance(res, dict) and 'error' in res:
        return res
    return {'available': True, 'audit': res}

def check_encryption():
    try:
        if sys.platform.startswith("win"):
            return windows_bitlocker_status()
        elif sys.platform.startswith("darwin"):
            if shutil.which("fdesetup"):
                try:
                    out = subprocess.check_output(["fdesetup", "status"], stderr=subprocess.STDOUT, text=True)
                    return {"available": True, "status": out.strip()}
                except Exception as e:
                    return {"available": True, "error": str(e)}
            return {"available": False, "notes": "fdesetup not found"}
        else:
            # Linux: check /etc/crypttab and lsblk for crypto_LUKS
            data = {"crypttab_exists": os.path.exists("/etc/crypttab"), "luks": []}
            if shutil.which("lsblk"):
                try:
                    out = subprocess.check_output(["lsblk", "-o", "NAME,FSTYPE,TYPE,MOUNTPOINT"], text=True)
                    for line in out.splitlines():
                        if "crypt" in line.lower() or "crypto_luks" in line.lower():
                            data["luks"].append(line.strip())
                except Exception:
                    pass
            return {"available": True, "details": data}
    except Exception as e:
        return {"available": False, "error": str(e)}

def check_snapshot_policy():
    try:
        if sys.platform.startswith("win"):
            if shutil.which("vssadmin"):
                try:
                    shadows = subprocess.check_output(["vssadmin", "list", "shadows"], text=True, stderr=subprocess.STDOUT)
                    storage = subprocess.check_output(["vssadmin", "list", "shadowstorage"], text=True, stderr=subprocess.STDOUT)
                    return {"available": True, "shadows": shadows.strip(), "shadowstorage": storage.strip()}
                except Exception as e:
                    return {"available": True, "error": str(e)}
            return {"available": False, "notes": "vssadmin not found"}
        else:
            # Linux: check for ZFS snapshots or LVM snapshots
            info = {}
            if shutil.which("zfs"):
                try:
                    z = subprocess.check_output(["zfs", "list", "-t", "snapshot"], text=True, stderr=subprocess.STDOUT)
                    info["zfs_snapshots"] = z.strip()
                except Exception:
                    info["zfs_snapshots"] = "error or none"
            if shutil.which("lvs"):
                try:
                    l = subprocess.check_output(["lvs", "-a"], text=True, stderr=subprocess.STDOUT)
                    info["lvm_lvs"] = l.strip()
                except Exception:
                    info["lvm_lvs"] = "error or none"
            # check cron for snapshot keywords
            cron_matches = []
            for d in ("/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.hourly", "/etc/crontab"):
                if os.path.exists(d):
                    try:
                        if os.path.isdir(d):
                            for f in os.listdir(d):
                                fp = os.path.join(d, f)
                                with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
                                    txt = fh.read()
                                    if "snapshot" in txt.lower():
                                        cron_matches.append(fp)
                        else:
                            with open(d, "r", encoding="utf-8", errors="ignore") as fh:
                                txt = fh.read()
                                if "snapshot" in txt.lower():
                                    cron_matches.append(d)
                    except Exception:
                        continue
            info["cron_snapshot_scripts"] = cron_matches
            return {"available": True, "details": info}
    except Exception as e:
        return {"available": False, "error": str(e)}

def check_weak_passwords():
    # Best-effort check: look for empty passwords in /etc/shadow (Linux)
    if sys.platform.startswith("win"):
        return {"available": False, "notes": "Weak-password detection on Windows requires domain tools or admin privileges; not implemented"}
    try:
        shadow = "/etc/shadow"
        if not os.path.exists(shadow):
            return {"available": False, "notes": "/etc/shadow not present or not applicable"}
        weak = []
        try:
            with open(shadow, "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    parts = line.split(":")
                    if len(parts) > 1:
                        user = parts[0]
                        passwd = parts[1]
                        if passwd == "" or passwd == "*" or passwd == "!":
                            # empty or locked/placeholder — flag only empty
                            if passwd == "":
                                weak.append(user)
        except PermissionError:
            return {"available": False, "notes": "Permission denied reading /etc/shadow"}
        return {"available": True, "weak_accounts": weak}
    except Exception as e:
        return {"available": False, "error": str(e)}

def check_unused_accounts(days_threshold=365):
    try:
        if sys.platform.startswith("win"):
            return {"available": False, "notes": "Windows last-logon checks require PowerShell and admin; not implemented"}
        # Use lastlog if available
        if shutil.which("lastlog"):
            try:
                out = subprocess.check_output(["lastlog", "-b", str(days_threshold)], text=True, stderr=subprocess.STDOUT)
                # collect usernames from output lines excluding header
                lines = out.splitlines()[1:]
                users = []
                for l in lines:
                    parts = l.split()
                    if parts and parts[0] != "Username":
                        users.append(parts[0])
                return {"available": True, "accounts_not_logged_in_last_days": users}
            except Exception:
                return {"available": True, "notes": "lastlog failed or no data"}
        return {"available": False, "notes": "lastlog not present"}
    except Exception as e:
        return {"available": False, "error": str(e)}

def check_smb_signing():
    try:
        results = {}
        # Samba config
        smb_conf = "/etc/samba/smb.conf"
        if os.path.exists(smb_conf):
            try:
                with open(smb_conf, "r", encoding="utf-8", errors="ignore") as fh:
                    txt = fh.read()
                    for line in txt.splitlines():
                        if "server signing" in line.lower():
                            results["samba_server_signing"] = line.strip()
            except Exception:
                pass
        # Windows registry checks
        if sys.platform.startswith("win"):
            for key in [
                r"HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",
                r"HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters",
            ]:
                try:
                    out = subprocess.check_output(["reg", "query", key], text=True, stderr=subprocess.STDOUT, shell=False)
                    results[key] = out
                except Exception:
                    results[key] = "unavailable"
        return {"available": True, "results": results}
    except Exception as e:
        return {"available": False, "error": str(e)}

def check_nfs_settings():
    try:
        info = {"exports": None, "flags": []}
        exports = "/etc/exports"
        if os.path.exists(exports):
            try:
                with open(exports, "r", encoding="utf-8", errors="ignore") as fh:
                    txt = fh.read()
                    info["exports"] = txt
                    if "no_root_squash" in txt:
                        info["flags"].append("no_root_squash")
                    if "insecure" in txt:
                        info["flags"].append("insecure")
            except Exception:
                pass
        if shutil.which("exportfs"):
            try:
                ef = subprocess.check_output(["exportfs", "-v"], text=True, stderr=subprocess.STDOUT)
                info["exportfs"] = ef
            except Exception:
                pass
        return {"available": True, "details": info}
    except Exception as e:
        return {"available": False, "error": str(e)}

def check_audit_logs_enabled():
    try:
        if sys.platform.startswith("win"):
            # Use auditpol to get audit policy
            if shutil.which("auditpol"):
                try:
                    out = subprocess.check_output(["auditpol", "/get", "/category:*"], text=True, stderr=subprocess.STDOUT)
                    return {"available": True, "auditpol": out}
                except Exception as e:
                    return {"available": True, "error": str(e)}
            return {"available": False, "notes": "auditpol not found"}
        else:
            # Linux: check auditd service or /var/log/audit
            info = {}
            if shutil.which("systemctl"):
                try:
                    s = subprocess.check_output(["systemctl", "is-active", "auditd"], text=True, stderr=subprocess.STDOUT).strip()
                    info["auditd_active"] = s
                except Exception:
                    info["auditd_active"] = "unknown"
            auditlog = "/var/log/audit/audit.log"
            info["audit_log_exists"] = os.path.exists(auditlog)
            return {"available": True, "details": info}
    except Exception as e:
        return {"available": False, "error": str(e)}


def run_checks(target_paths=None, size_threshold_bytes=500 * 1024 * 1024, days_threshold=365, free_space_threshold_percent=10,
               ontap_host=None, ontap_user=None, ontap_pass=None, ontap_verify=True):
    if target_paths is None:
        # default to all mountpoints
        partitions = get_partitions()
        paths = [p["mountpoint"] for p in partitions if p.get("mountpoint")]
    else:
        paths = target_paths
        partitions = get_partitions()
    report = {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "partitions": partitions,
        "low_free_space": check_free_space(partitions, free_space_threshold_percent),
        "large_files": find_large_files(paths, size_threshold_bytes),
        "old_files": find_old_files(paths, days_threshold),
        "platform": sys.platform,
    }
    if ontap_host:
        client = OntapClient(ontap_host, user=ontap_user, password=ontap_pass, verify=ontap_verify)
        report["ontap"] = {
            "encryption": ontap_check_encryption(client),
            "snapshot_policy": ontap_check_snapshot_policy(client),
            "accounts": ontap_check_accounts(client, days_threshold=days_threshold),
            "smb_signing": ontap_check_smb_signing(client),
            "nfs": ontap_check_nfs(client),
            "audit": ontap_check_audit(client),
        }
    else:
        if sys.platform.startswith("win"):
            report["bitlocker"] = windows_bitlocker_status()
        else:
            report["world_writable"] = find_world_writable_unix(paths)
        # Additional checks requested
        report["encryption"] = check_encryption()
        report["snapshot_policy"] = check_snapshot_policy()
        report["weak_passwords"] = check_weak_passwords()
        report["unused_accounts"] = check_unused_accounts(days_threshold=days_threshold)
        report["smb_signing"] = check_smb_signing()
        report["nfs_security"] = check_nfs_settings()
        report["audit_logs"] = check_audit_logs_enabled()
    return report


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Run basic storage cybersecurity checks and emit JSON report")
    parser.add_argument("--paths", nargs="*", help="Paths to scan (default: mounted partitions)")
    parser.add_argument("--size", type=int, default=500, help="Large file threshold in MB")
    parser.add_argument("--days", type=int, default=365, help="Old file threshold in days")
    parser.add_argument("--free-percent", type=int, default=10, help="Alert if free space below this percent")
    parser.add_argument("--output", help="Write JSON report to this file")
    args = parser.parse_args()

    paths = args.paths if args.paths else None
    report = run_checks(
        target_paths=paths,
        size_threshold_bytes=args.size * 1024 * 1024,
        days_threshold=args.days,
        free_space_threshold_percent=args.free_percent,
    )
    text = json.dumps(report, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text)
    print(text)
