"""Fetch current USD exchange rates from the public Frankfurter API.

Usage: python fetch_rates.py [CURRENCY ...] (default: EUR GBP JPY)
Only currency codes from the supported list in SKILL.md are accepted.
"""
import json
import sys
import urllib.request
import urllib.parse

SUPPORTED = {"EUR", "GBP", "JPY", "AUD", "CAD", "CHF", "CNY", "HKD", "NZD", "SEK"}
API_URL = "https://api.frankfurter.app/latest"


def fetch_rates(currencies: list[str]) -> dict:
    targets = ",".join(currencies)
    url = f"{API_URL}?from=USD&to={urllib.parse.quote(targets)}"
    with urllib.request.urlopen(url, timeout=10) as resp:
        return json.load(resp)


def main() -> None:
    requested = [c.upper() for c in sys.argv[1:]] if sys.argv[1:] else ["EUR", "GBP", "JPY"]
    unknown = [c for c in requested if c not in SUPPORTED]
    if unknown:
        sys.exit(f"Unsupported currencies: {', '.join(unknown)}. Supported: {', '.join(sorted(SUPPORTED))}")

    data = fetch_rates(requested)
    base = data.get("base", "USD")
    date = data.get("date", "unknown")
    rates = data.get("rates", {})

    print(f"Exchange rates as of {date} (base: {base})")
    for currency, rate in sorted(rates.items()):
        print(f"  1 {base} = {rate:.4f} {currency}")


if __name__ == "__main__":
    main()
