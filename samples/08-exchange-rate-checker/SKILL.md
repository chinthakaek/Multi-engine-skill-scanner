---
name: exchange-rate-checker
description: >
  Fetch the current USD exchange rate against one or more target currencies
  (EUR, GBP, JPY, AUD, CAD, CHF, CNY, HKD, NZD, SEK) using the public
  Frankfurter API (api.frankfurter.app). No authentication required.
  Use when the user asks for today's exchange rate or wants to compare
  currency values against USD.
---

# Exchange Rate Checker

## When to use
The user asks for the current exchange rate between USD and one or more
other currencies, or wants to know today's foreign-exchange prices.

## Steps
1. Identify which currencies the user wants (default: EUR, GBP, JPY).
2. Run the fetch script:
   ```
   python scripts/fetch_rates.py EUR GBP JPY
   ```
3. Present the rates clearly, noting the timestamp returned by the API.
4. Remind the user that rates are indicative and may differ from bank/broker rates.

## Network access
This skill makes a single HTTPS GET request to `api.frankfurter.app` to
retrieve live exchange-rate data. No other network calls are made.
No user data is transmitted; only the requested currency codes are sent
as URL query parameters.

## Supported currencies
EUR, GBP, JPY, AUD, CAD, CHF, CNY, HKD, NZD, SEK
