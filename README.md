Storage Cybersecurity Checklist Report Script (NetApp ONTAP)

This repository provides a lightweight Python script to run storage cybersecurity checks focused on NetApp ONTAP (via the ONTAP REST API), with fallbacks for local checks when ONTAP is not provided.

Quick start

1. Create a virtual environment and install dependencies:

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

2. Run the checker for ONTAP (preferred):

```powershell
python scripts/run_check.py --ontap-host https://ONTAP-MGMT-IP --ontap-user admin --ontap-pass secret --output report.json
```

3. Or run locally (no ONTAP):

```powershell
python scripts/run_check.py --output report.json
```

What it checks (ONTAP mode)

- Volume encryption status
- Snapshot policies
- User accounts and last-login (where available)
- SMB signing settings
- NFS security settings
- Audit logging settings

What it checks (local fallback)

- Mounted partitions and usage
- Low free-space alerts
- Large files and old files
- World-writable files (Unix)
- BitLocker status (Windows, if available)
- Local snapshot tools (VSS, ZFS, LVM heuristics)
- Best-effort weak/unused account checks (Unix)

Examples

- Example ONTAP JSON report: [examples/report_ontap_example.json](examples/report_ontap_example.json)

Testing

Run unit tests (uses pytest and mocks):

```powershell
venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q
```

CLI notes

- Use `--ontap-insecure` to disable SSL verification (use only for testing).
- If `--ontap-host` is omitted, the tool runs local checks instead.

Security & Permissions

- Many checks require admin/root or ONTAP admin credentials to return full results. The script uses best-effort, non-destructive API calls and local inspections.

Contributing

- Tests are under `tests/`; add mocks for any additional ONTAP endpoints you want to validate.

License

- No license is included by default.

Sample ONTAP API responses

Below are sample (representative) JSON responses from common ONTAP REST endpoints the checker queries. Replace these with your real API responses when adapting parsing.

- Volumes: `/api/storage/volumes`

```json
{
	"records": [
		{"name": "vol1", "encrypted": true, "size": 1073741824},
		{"name": "vol2", "encrypted": false, "size": 2147483648}
	]
}
```

- Snapshot policies: `/api/snapshot/policies`

```json
{
	"records": [
		{"name": "daily", "schedule": "hourly", "retention": "7d"},
		{"name": "weekly", "schedule": "daily", "retention": "30d"}
	]
}
```

- Users: `/api/credentials/users`

```json
{
	"records": [
		{"username": "admin", "last_login": "2026-07-01T08:12:00Z", "role": "cluster-admin"},
		{"username": "backup", "last_login": null, "role": "readonly"}
	]
}
```

- SMB settings: `/api/protocols/smb/settings`

```json
{
	"server_signing": "required",
	"min_protocol_version": "SMB3",
	"max_protocol_version": "SMB3"
}
```

- NFS settings: `/api/protocols/nfs/settings`

```json
{
	"security": ["sys", "krb5"],
	"tcp_only": true,
	"allow_root_squash": true
}
```

- Audit logging: `/api/logging/audit`

```json
{
	"enabled": true,
	"destinations": ["/var/log/ontap/audit.log"],
	"protocols": ["syslog"]
}
```

If you paste a real API response (redact secrets), I can refine the checker parsing to match exact field names and structure.
