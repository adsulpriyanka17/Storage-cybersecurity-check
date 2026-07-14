from storage_check.checker import run_checks
import argparse
import json


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--paths", nargs="*", help="Paths to scan (optional)")
    parser.add_argument("--size", type=int, default=500, help="Large file threshold in MB")
    parser.add_argument("--days", type=int, default=365, help="Old file threshold in days")
    parser.add_argument("--free-percent", type=int, default=10, help="Alert if free space below this percent")
    parser.add_argument("--output", help="Write JSON report to this file")
    parser.add_argument("--ontap-host", help="ONTAP management IP or URL")
    parser.add_argument("--ontap-user", help="ONTAP username")
    parser.add_argument("--ontap-pass", help="ONTAP password")
    parser.add_argument("--ontap-insecure", action="store_true", help="Disable SSL verification for ONTAP API")
    args = parser.parse_args()

    paths = args.paths if args.paths else None
    report = run_checks(
        target_paths=paths,
        size_threshold_bytes=args.size * 1024 * 1024,
        days_threshold=args.days,
        free_space_threshold_percent=args.free_percent,
        ontap_host=args.ontap_host,
        ontap_user=args.ontap_user,
        ontap_pass=args.ontap_pass,
        ontap_verify=not bool(args.ontap_insecure),
    )
    pretty = json.dumps(report, indent=2)
    print(pretty)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(pretty)


if __name__ == "__main__":
    main()
