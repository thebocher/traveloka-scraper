"""
Traveloka Hotel Rate Scraper
============================
Scrapes room rates from a Traveloka hotel detail page using the internal API.
No BeautifulSoup — pure requests library.

API flow:
  1. GET hotel detail page  →  session cookies (clientSessionId) + WWW-App-Version header
  2. POST /api/v2/hotel/search/rooms  →  room list with full pricing

Bot-protection note:
  Traveloka uses AWS WAF + DataDome which require a real browser session.
  The script tries a clean GET-based session first; if blocked (HTTP 202 WAF
  challenge), supply fresh browser cookies via --cookies.

  How to get fresh cookies:
    1. Open the hotel page in Chrome.
    2. DevTools → Network tab → find the "rooms" POST request.
    3. Right-click → "Copy as cURL".
    4. Extract the cookie string from -b '...' and pass it to --cookies.

Deep link format:
  https://www.traveloka.com/<locale>/hotel/detail
    ?spec=<DD-MM-YYYY>.<DD-MM-YYYY>.<adults>.<rooms>.HOTEL.<hotel_id>.<slug>.<unk>

Usage:
  python script.py
  python script.py --cookies "clientSessionId=...; aws-waf-token=...; datadome=..."
  python script.py --link "https://www.traveloka.com/en-th/hotel/detail?spec=..."
"""

import sys
import os
import json
import uuid
import subprocess
import argparse
import requests
from datetime import datetime
from urllib.parse import urlparse, parse_qs

# ── Configuration ─────────────────────────────────────────────────────────────

DEEP_LINK = (
    "https://www.traveloka.com/en-th/hotel/detail"
    "?spec=20-02-2025.21-02-2025.1.1.HOTEL.9000001153383"
    ".novotel%20hua%20hin%20cha-am%20beach%20resort%20&%20spa.2"
)
# The original task URL used Feb 2025 dates which are now in the past.
# parse_deep_link() auto-advances them to tomorrow when they are stale.

ROOMS_API = "https://www.traveloka.com/api/v2/hotel/search/rooms"
USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/147.0.0.0 Safari/537.36"
)

# ── Deep link utilities ───────────────────────────────────────────────────────


def generate_deep_link(
    hotel_id: str,
    slug: str,
    checkin: str,  # DD-MM-YYYY
    checkout: str,  # DD-MM-YYYY
    adults: int = 1,
    rooms: int = 1,
    locale: str = "en-th",
    unk: str = "2",
) -> str:
    """Build a Traveloka hotel deep link programmatically."""
    spec = f"{checkin}.{checkout}.{adults}.{rooms}.HOTEL.{hotel_id}.{slug}.{unk}"
    return f"https://www.traveloka.com/{locale}/hotel/detail?spec={spec}"


def parse_deep_link(url: str) -> dict:
    """Extract booking parameters from a Traveloka deep link URL.

    If the check-in date is in the past the dates are auto-advanced:
    check-in → tomorrow, check-out → tomorrow + original stay length.
    """
    from datetime import timedelta

    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    spec = qs.get("spec", [""])[0]
    parts = spec.split(".")

    checkin_str = parts[0]  # DD-MM-YYYY
    checkout_str = parts[1]
    adults = int(parts[2])
    rooms = int(parts[3])
    hotel_id = parts[5]
    slug = parts[6]

    checkin_dt = datetime.strptime(checkin_str, "%d-%m-%Y")
    checkout_dt = datetime.strptime(checkout_str, "%d-%m-%Y")
    num_nights = max((checkout_dt - checkin_dt).days, 1)

    # Auto-advance stale dates so the API doesn't reject with NOT_ELIGIBLE_FOR_BACKDATE
    today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    if checkin_dt < today:
        checkin_dt = today + timedelta(days=1)
        checkout_dt = checkin_dt + timedelta(days=num_nights)
        checkin_str = checkin_dt.strftime("%d-%m-%Y")
        checkout_str = checkout_dt.strftime("%d-%m-%Y")

    def _date_parts(dt: datetime) -> dict:
        return {"day": str(dt.day), "month": str(dt.month), "year": str(dt.year)}

    return {
        "hotel_id": hotel_id,
        "slug": slug,
        "checkin_str": checkin_str,
        "checkout_str": checkout_str,
        "checkin_parts": _date_parts(checkin_dt),
        "checkout_parts": _date_parts(checkout_dt),
        "num_nights": num_nights,
        "adults": adults,
        "rooms": rooms,
        "deep_link": url,
    }


# ── WAF token ─────────────────────────────────────────────────────────────────

_SOLVER_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "waf_solver.js")


def get_waf_token(page_url: str, timeout: int = 30) -> str | None:
    """
    Run waf_solver.js as a subprocess and return the aws-waf-token value.
    Returns None if the solver fails or times out.
    """
    try:
        result = subprocess.run(
            ["node", _SOLVER_PATH, page_url],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if result.returncode == 0:
            token = result.stdout.strip()
            if token:
                return token
        print(f"[waf_solver] exit {result.returncode}", file=sys.stderr)
        if result.stderr:
            # Print last few lines so the user can see what went wrong
            tail = "\n".join(result.stderr.strip().splitlines()[-6:])
            print(f"[waf_solver stderr]\n{tail}", file=sys.stderr)
    except subprocess.TimeoutExpired:
        print("[waf_solver] timed out", file=sys.stderr)
    except FileNotFoundError:
        print("[waf_solver] 'node' not found in PATH", file=sys.stderr)
    return None


# ── Session setup ─────────────────────────────────────────────────────────────


def parse_cookie_string(cookie_str: str) -> dict:
    """Convert a 'key=val; key2=val2' cookie string into a dict."""
    cookies = {}
    for part in cookie_str.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            cookies[k.strip()] = v.strip()
    return cookies


def build_session(
    deep_link: str,
    extra_cookies: dict | None = None,
) -> tuple[requests.Session, str]:
    """
    Create a requests Session with Traveloka cookies.

    Always does a plain GET to obtain WWW-App-Version and base cookies.
    If extra_cookies are provided the jar is replaced entirely with them.
    Otherwise waf_solver.js is run automatically to obtain aws-waf-token,
    which is added on top of the GET cookies.

    Returns (session, app_version).
    """
    from requests.cookies import RequestsCookieJar

    session = requests.Session()
    page_headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-GB,en;q=0.9",
        "Cache-Control": "no-cache",
    }
    resp = session.get(deep_link, headers=page_headers, timeout=20)
    resp.raise_for_status()

    app_version = resp.headers.get("WWW-App-Version", "")

    if extra_cookies:
        jar = RequestsCookieJar()
        for k, v in extra_cookies.items():
            jar.set(k, v, domain="www.traveloka.com", path="/")
        session.cookies = jar
    else:
        print("Running WAF solver to obtain aws-waf-token...")
        token = get_waf_token(deep_link)
        if token:
            session.cookies.set(
                "aws-waf-token", token, domain="www.traveloka.com", path="/"
            )
            print("aws-waf-token acquired.")
        else:
            print("WARNING: could not acquire aws-waf-token; request may be blocked.")

    return session, app_version


# ── API call ──────────────────────────────────────────────────────────────────


def fetch_rooms(
    params: dict,
    session: requests.Session,
    app_version: str,
) -> dict:
    """
    POST to Traveloka's room search API and return the raw JSON response.

    Custom headers required by the API (reverse-engineered from browser traffic):
      tv-clientsessionid  cookie value — identifies the browser session
      tv-mcc-id           marketing context cookie — set by browser JS init
      www-app-version     from page response header — JS bundle version
      x-domain            "accomRoom" — scopes the request to accommodation
      t-a-v               numeric build flag from browser
    """
    client_session_id = session.cookies.get("clientSessionId", "")
    tv_mcc_id = session.cookies.get("tv_mcc_id", "")
    ci = params["checkin_parts"]
    co = params["checkout_parts"]

    api_headers = {
        "accept": "*/*",
        "accept-language": "en-GB,en;q=0.9",
        "cache-control": "no-cache",
        "content-type": "application/json",
        "origin": "https://www.traveloka.com",
        "pragma": "no-cache",
        "referer": params["deep_link"],
        "sec-ch-ua": '"Google Chrome";v="147", "Not.A/Brand";v="8", "Chromium";v="147"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"macOS"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "t-a-v": "262387",
        "tv-clientsessionid": client_session_id,
        "tv-country": "TH",
        "tv-currency": "THB",
        "tv-language": "en_TH",
        "tv-mcc-id": tv_mcc_id,
        "user-agent": USER_AGENT,
        "www-app-version": app_version,
        "x-client-interface": "desktop",
        "x-did": "MDFLUUFNN1NSSDA4WUQwTlgzOFM0TlQzUDE=",
        "x-domain": "accomRoom",
        "x-route-prefix": "en-th",
    }

    payload = {
        "fields": [],
        "data": {
            "contexts": {
                "hotelDetailURL": params["deep_link"],
                "bookingId": None,
                "sourceIdentifier": "HOTEL_DETAIL",
                "shouldDisplayAllRooms": False,
                "marketingContextCapsule": {
                    "referrer_url": params["deep_link"],
                    "page_full_url": params["deep_link"],
                    "client_user_agent": USER_AGENT,
                },
            },
            "prevSearchId": "undefined",
            "numInfants": 0,
            "ccGuaranteeOptions": {
                "ccInfoPreferences": ["CC_TOKEN", "CC_FULL_INFO"],
                "ccGuaranteeRequirementOptions": ["CC_GUARANTEE"],
            },
            "rateTypes": ["PAY_NOW", "PAY_AT_PROPERTY"],
            "isJustLogin": False,
            "isReschedule": False,
            "preview": False,
            "monitoringSpec": {
                "referrer": params["deep_link"],
                "lastKeyword": params["slug"],
            },
            "hotelId": params["hotel_id"],
            "currency": "THB",
            "labelContext": {},
            "isExtraBedIncluded": True,
            "hasPromoLabel": False,
            "supportedRoomHighlightTypes": ["ROOM"],
            "checkInDate": {
                "day": ci["day"],
                "month": ci["month"],
                "year": ci["year"],
            },
            "checkOutDate": {
                "day": co["day"],
                "month": co["month"],
                "year": co["year"],
            },
            "numOfNights": params["num_nights"],
            "numAdults": params["adults"],
            "numRooms": params["rooms"],
            "numChildren": 0,
            "childAges": [],
            "tid": str(uuid.uuid4()),
        },
        "clientInterface": "desktop",
    }

    resp = session.post(ROOMS_API, headers=api_headers, json=payload, timeout=30)

    waf_action = resp.headers.get("x-amzn-waf-action", "")
    if resp.status_code in (202, 405) or waf_action:
        raise RuntimeError(
            f"Blocked by AWS WAF (HTTP {resp.status_code}, action={waf_action or 'challenge'}).\n"
            "The rooms API endpoint requires a CAPTCHA-level WAF token which can only\n"
            "be obtained from a real browser session.\n\n"
            "Supply browser cookies via --cookies:\n"
            "  1. Open the hotel page in Chrome.\n"
            "  2. DevTools → Network → find the 'rooms' POST request.\n"
            "  3. Right-click → 'Copy as cURL'.\n"
            "  4. Extract the -b '...' cookie string and pass it to --cookies."
        )

    resp.raise_for_status()
    return resp.json()


# ── Response normaliser ───────────────────────────────────────────────────────


def _safe(d, *keys, default=None):
    """Drill into a nested dict without raising KeyError."""
    for k in keys:
        if not isinstance(d, dict):
            return default
        d = d.get(k, default)
        if d is None:
            return default
    return d


def _to_float(value) -> float | None:
    """Convert a numeric string like '161693' to a float, or return None."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _breakfast(inv: dict) -> str:
    """Determine the breakfast / meal plan label for a rate."""
    if inv.get("isBreakfastIncluded"):
        display = _safe(inv, "mealPlanDisplay", "displayMealPlanIncluded")
        return str(display) if display else "Breakfast Included"
    meal_id = _safe(inv, "mealPlanDisplay", "mealId")
    if meal_id and str(meal_id) != "ROOM_ONLY":
        return str(meal_id).replace("_", " ").title()
    return "Room Only"


def _cancel_policy(inv: dict) -> str:
    """Extract the human-readable cancellation policy label."""
    label = _safe(inv, "roomCancellationPolicy", "cancellationPolicyLabel")
    if label:
        return str(label)
    display = _safe(inv, "cancellationPolicyDisplay", "label")
    if display:
        return str(display)
    if inv.get("isRefundable") is True:
        return "Refundable"
    if inv.get("isRefundable") is False:
        return "Non-Refundable"
    return "Unknown"


def normalise_rooms(raw: dict) -> list[dict]:
    """
    Walk the raw API response and produce a flat list of rate objects.

    Response structure (from /api/v2/hotel/search/rooms):
      data.recommendedEntries[]          — room types
        .name                            — room display name
        .hotelRoomInventoryList[]        — individual rates per room type
          .inventoryName                 — rate name (may be null)
          .maxOccupancy                  — max guests (string)
          .rateDisplay.baseFare          — displayed price before taxes
          .rateDisplay.taxes             — tax amount
          .rateDisplay.totalFare         — total price including taxes
          .strikethroughDisplayFlag      — True when a discount is applied
          .strikethroughRateDisplay      — original (crossed-out) price info
          .finalPrice.perRoomPerNightDisplay  — per-night breakdown
          .finalPrice.totalPriceRateDisplay   — full-stay total
          .roomCancellationPolicy.cancellationPolicyLabel
          .mealPlanDisplay / .isBreakfastIncluded
    """
    rates = []

    entries = _safe(raw, "data", "recommendedEntries") or []

    for room in entries:
        room_name = room.get("name") or "Unknown Room"

        for inv in room.get("hotelRoomInventoryList") or []:
            # ── Rate name ─────────────────────────────────────────────────
            rate_name = inv.get("inventoryName") or room_name

            # ── Pricing ───────────────────────────────────────────────────
            # rateDisplay holds the *current* (possibly discounted) price.
            # Amounts are strings in the API response.
            rd = inv.get("rateDisplay") or {}
            price = _to_float(_safe(rd, "baseFare", "amount"))
            currency = _safe(rd, "baseFare", "currency") or "THB"
            total_taxes = _to_float(_safe(rd, "taxes", "amount"))
            total_price = _to_float(_safe(rd, "totalFare", "amount"))

            # Original / struck-through price when a discount is active
            original_price = None
            if inv.get("strikethroughDisplayFlag"):
                std = inv.get("strikethroughRateDisplay") or {}
                original_price = _to_float(_safe(std, "baseFare", "amount"))
                # Discard if it equals the current price (no real discount)
                if original_price == price:
                    original_price = None

            # Per-stay breakdown (net/shown/total per night × nights)
            fp = inv.get("finalPrice") or {}
            pn = fp.get("perRoomPerNightDisplay") or {}
            ts = fp.get("totalPriceRateDisplay") or {}
            net_price_per_stay = _to_float(_safe(pn, "exclusiveFinalPrice", "amount"))
            shown_price_per_stay = _to_float(_safe(pn, "inclusiveFinalPrice", "amount"))
            total_price_per_stay = _to_float(_safe(ts, "totalFare", "amount"))

            # ── Build rate object ─────────────────────────────────────────
            rate: dict = {
                "room_name": room_name,
                "rate_name": rate_name,
                "num_guests": inv.get("maxOccupancy"),
                "cancellation_policy": _cancel_policy(inv),
                "breakfast": _breakfast(inv),
                "price": price,
                "currency": currency,
                "total_taxes": total_taxes,
                "total_price": total_price,
            }

            if original_price is not None:
                rate["original_price"] = original_price

            # Include per-stay breakdown when the data is present
            if any(
                v is not None
                for v in [
                    net_price_per_stay,
                    shown_price_per_stay,
                    total_price_per_stay,
                ]
            ):
                rate["net_price_per_stay"] = net_price_per_stay
                rate["shown_price_per_stay"] = shown_price_per_stay
                rate["total_price_per_stay"] = total_price_per_stay

            rates.append(rate)

    return rates


# ── Main ──────────────────────────────────────────────────────────────────────


def main():
    parser = argparse.ArgumentParser(description="Scrape Traveloka hotel rates.")
    parser.add_argument("--link", default=DEEP_LINK, help="Hotel detail deep link URL")
    parser.add_argument(
        "--cookies",
        default=None,
        help=(
            "Browser cookie string (from DevTools 'Copy as cURL'). "
            "Required when AWS WAF blocks the automated session."
        ),
    )
    parser.add_argument(
        "--dump-raw",
        action="store_true",
        help="Save raw API response to raw_response.json for debugging",
    )
    parser.add_argument(
        "--from-file",
        metavar="PATH",
        default=None,
        help=(
            "Load a previously saved raw API response JSON instead of making "
            "live requests (useful when bot-protection tokens are unavailable). "
            "Example: --from-file sample_response.json"
        ),
    )
    args = parser.parse_args()

    params = parse_deep_link(args.link)

    # Show generated deep link
    deep_link = generate_deep_link(
        hotel_id=params["hotel_id"],
        slug=params["slug"],
        checkin=params["checkin_str"],
        checkout=params["checkout_str"],
        adults=params["adults"],
        rooms=params["rooms"],
    )
    print("Generated deep link:")
    print(deep_link)
    print()

    # Load from file OR fetch live
    if args.from_file:
        print(f"Loading response from {args.from_file} ...")
        with open(args.from_file) as f:
            raw = json.load(f)
        print()
    else:
        extra_cookies = parse_cookie_string(args.cookies) if args.cookies else None
        print("Initializing session...")
        session, app_version = build_session(params["deep_link"], extra_cookies)
        print(f"App version : {app_version}")
        print()
        print("Fetching rooms from Traveloka API...")
        try:
            raw = fetch_rooms(params, session, app_version)
        except RuntimeError as e:
            print(f"ERROR: {e}")
            sys.exit(1)

    if args.dump_raw:
        with open("raw_response.json", "w") as f:
            json.dump(raw, f, indent=2, ensure_ascii=False)
        print("Raw response saved to raw_response.json")

    rates = normalise_rooms(raw)

    if not rates:
        print("No rates extracted — saving raw response for inspection.")
        with open("raw_response.json", "w") as f:
            json.dump(raw, f, indent=2, ensure_ascii=False)
        sys.exit(1)

    output = {"rates": rates}
    print(f"Extracted {len(rates)} rate(s):\n")
    print(json.dumps(output, indent=2, ensure_ascii=False))

    with open("rates_output.json", "w") as f:
        json.dump(output, f, indent=2, ensure_ascii=False)
    print(f"\nSaved to rates_output.json")


if __name__ == "__main__":
    main()
