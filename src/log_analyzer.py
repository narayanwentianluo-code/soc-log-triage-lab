
import csv
from collections import Counter
from pathlib import Path

# Project paths
BASE_DIR = Path(__file__).resolve().parents[1]
LOG_FILE = BASE_DIR / "data" / "sample_auth_logs.csv"
REPORT_FILE = BASE_DIR / "reports" / "triage_report.txt"

# Detection threshold
FAILED_LOGIN_THRESHOLD = 3


def load_logs(file_path):
    """Read authentication events from a CSV file."""
    with file_path.open("r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        required_columns = {
            "timestamp", "username", "source_ip", "event_type", "status"
        }

        if not required_columns.issubset(reader.fieldnames or []):
            raise ValueError("CSV is missing one or more required columns.")

        return list(reader)


def analyze_logs(logs):
    """Count successful and failed logins and identify suspicious IPs."""
    failed_by_ip = Counter()
    successful_count = 0
    failed_count = 0

    for log in logs:
        status = log["status"].strip().lower()
        source_ip = log["source_ip"].strip()

        if status == "failed":
            failed_count += 1
            failed_by_ip[source_ip] += 1

        elif status == "success":
            successful_count += 1

    suspicious_ips = {
        ip: count
        for ip, count in failed_by_ip.items()
        if count >= FAILED_LOGIN_THRESHOLD
    }

    return successful_count, failed_count, suspicious_ips


def generate_report(successful, failed, suspicious_ips):
    """Create a readable security triage report."""
    lines = [
        "SOC LOG TRIAGE REPORT",
        "=" * 40,
        f"Successful logins: {successful}",
        f"Failed logins: {failed}",
        f"Detection threshold: {FAILED_LOGIN_THRESHOLD} failures",
        "",
        "SUSPICIOUS IP ADDRESSES",
        "-" * 40,
    ]

    if suspicious_ips:
        for ip, count in sorted(
            suspicious_ips.items(),
            key=lambda item: item[1],
            reverse=True
        ):
            lines.append(f"{ip} | Failed attempts: {count}")
    else:
        lines.append("No IP addresses crossed the threshold.")

    lines.extend([
        "",
        "Note: Threshold alerts are indicators for investigation,",
        "not proof of malicious activity.",
    ])

    report = "\n".join(lines)
    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)
    REPORT_FILE.write_text(report, encoding="utf-8")

    return report


def main():
    """Run the complete log analysis workflow."""
    try:
        logs = load_logs(LOG_FILE)
        successful, failed, suspicious_ips = analyze_logs(logs)
        report = generate_report(successful, failed, suspicious_ips)

        print(report)
        print(f"\nReport saved to: {REPORT_FILE}")

    except (FileNotFoundError, ValueError) as error:
        print(f"Error: {error}")


if __name__ == "__main__":
    main()
