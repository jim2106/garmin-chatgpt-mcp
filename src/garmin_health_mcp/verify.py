"""Opt-in live checks: output status and structure only, never health readings or tokens."""
import argparse
import json

from .client import ENDPOINTS, GarminClient, GarminError, validate_date


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--date", required=True, help="Garmin calendar date YYYY-MM-DD")
    args = parser.parse_args()
    day = validate_date(args.date)
    api = GarminClient()
    report = {"checked_date": day, "health_values_recorded": False, "endpoints": {}}
    failed = False
    try:
        for metric in ENDPOINTS:
            kwargs = {"day": day} if metric in ("sleep", "heart_rate", "hrv") else {"start": day, "end": day}
            if metric == "activities":
                kwargs = {"limit": 1}
            try:
                result = api.read(metric, **kwargs)
                data = result["data"]
                report["endpoints"][metric] = {"request": "succeeded", "json_type": type(data).__name__,
                                               "top_level_nonempty": data is not None and data != {} and data != []}
                del result, data
            except GarminError as exc:
                failed = True
                report["endpoints"][metric] = {"request": "failed", "code": exc.code, "http_status": exc.status}
                # Stop at the first concrete access/network blocker, without trying other endpoints.
                break
        report["status"] = api.status()
        print(json.dumps(report, ensure_ascii=False, indent=2))
    finally:
        api.close()
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
