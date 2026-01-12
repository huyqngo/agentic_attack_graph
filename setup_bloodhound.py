#!/usr/bin/env python3
"""
BloodHound Icon Registration Script

This script registers custom node type icons with BloodHound's API,
enabling proper visualization of custom node types in BloodHound Open Graph format.
"""

import argparse
import base64
import hmac
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    import requests
except ImportError:
    print("Error: 'requests' library is required. Install it with: pip install requests")
    sys.exit(1)


# Configuration defaults
DEFAULT_BH_URL = "http://localhost:8080"
ICON_CONFIG_FILE = Path(__file__).parent / "agentic_radar" / "report" / "icons.json"


def load_icons(config_file: Path) -> dict:
    """Load icon configuration from JSON file.

    Args:
        config_file: Path to icons.json file

    Returns:
        Dictionary containing icon configuration

    Raises:
        FileNotFoundError: If the config file doesn't exist
        json.JSONDecodeError: If the file contains invalid JSON
    """
    if not config_file.exists():
        raise FileNotFoundError(f"Error: Could not find {config_file}")

    with open(config_file, "r", encoding="utf-8") as f:
        custom_icons = json.load(f)

    return custom_icons


def generate_signed_request_headers(
    method: str, uri: str, body: bytes, token_id: str, token_key: str
) -> dict:
    """Generate signed request headers for BloodHound API.

    Args:
        method: HTTP method (e.g., "POST")
        uri: Request URI path (e.g., "/api/v2/custom-nodes")
        body: Request body as bytes (empty bytes if no body)
        token_id: The API token ID (public identifier)
        token_key: The API token key (secret for HMAC)

    Returns:
        Dictionary containing Authorization, RequestDate, and Signature headers
    """
    # Generate RFC3339 datetime truncated to hour precision
    now = datetime.now(timezone.utc)
    request_date = now.strftime("%Y-%m-%dT%H")  # Truncated to hour
    request_datetime_full = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    # Step 1: OperationKey - HMAC of method + uri
    operation_string = method + uri
    digester = hmac.new(token_key.encode('utf-8'), operation_string.encode('utf-8'), digestmod='sha256')
    operation_key = digester.digest()

    # Step 2: DateKey - HMAC of operation_key with date[:13]
    digester = hmac.new(operation_key, request_date.encode('utf-8'), digestmod='sha256')
    date_key = digester.digest()

    # Step 3: BodyKey - HMAC of date_key with body (or just date_key if no body)
    if body:
        digester = hmac.new(date_key, body, digestmod='sha256')
        final_hash = digester.digest()
    else:
        final_hash = date_key

    # Step 4: Base64 encode the final hash
    signature = base64.b64encode(final_hash).decode('utf-8')

    return {
        "Authorization": f"bhesignature {token_id}",
        "RequestDate": request_datetime_full,
        "Signature": signature,
        "Content-Type": "application/json",
    }


def register_icons(
    bh_url: str, token_id: str, token_key: str, custom_icons: dict, verify_ssl: bool = False
) -> bool:
    """Register custom icons with BloodHound API using signed requests.

    Args:
        bh_url: BloodHound base URL (e.g., http://localhost:8080)
        token_id: API token ID (public identifier)
        token_key: API token key (secret for HMAC signing)
        custom_icons: Dictionary containing icon configuration
        verify_ssl: Whether to verify SSL certificates (default: False)

    Returns:
        True if registration was successful, False otherwise
    """
    url = f"{bh_url.rstrip('/')}/api/v2/custom-nodes"
    uri = "/api/v2/custom-nodes"

    # Payload structure requires wrapping in "custom_types"
    payload = {"custom_types": custom_icons}
    body_json = json.dumps(payload, separators=(',', ':')).encode('utf-8')

    # Generate signed request headers
    headers = generate_signed_request_headers("POST", uri, body_json, token_id, token_key)

    print(f"[*] Registering {len(custom_icons)} custom icons...")
    print(f"[*] Connecting to BloodHound at {url}...")

    try:
        response = requests.post(url, headers=headers, data=body_json, verify=verify_ssl, timeout=10)

        if response.status_code in [200, 201]:
            print("[+] Success! Icons registered.")
            return True
        else:
            print(f"[-] Failed. Status: {response.status_code}")
            try:
                error_detail = response.json()
                print(f"[-] Error details: {error_detail}")
            except json.JSONDecodeError:
                print(f"[-] Response: {response.text}")
            return False
    except requests.exceptions.ConnectionError:
        print(f"[-] Error: Could not connect to BloodHound at {url}")
        print("[-] Please ensure BloodHound is running and accessible.")
        return False
    except requests.exceptions.Timeout:
        print(f"[-] Error: Request to BloodHound timed out")
        return False
    except requests.exceptions.RequestException as e:
        print(f"[-] Error: {e}")
        return False


def main():
    """Main function to parse arguments and register icons."""
    parser = argparse.ArgumentParser(
        description="Register custom node type icons with BloodHound",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Using environment variables
  export BLOODHOUND_TOKEN_ID="your_token_id_here"
  export BLOODHOUND_TOKEN_KEY="your_token_key_here"
  export BLOODHOUND_URL="http://localhost:8080"
  python setup_bloodhound.py

  # Using command-line arguments
  python setup_bloodhound.py --url http://localhost:8080 \\
      --token-id your_token_id --token-key your_token_key

  # With SSL verification enabled
  python setup_bloodhound.py --token-id your_token_id --token-key your_token_key --verify-ssl

How to get API tokens:
  1. Log into BloodHound (http://localhost:8080)
  2. Go to Settings (Gear Icon) -> Administration -> Manage Clients
  3. Click Generate Token
  4. You will receive two values:
     - Token ID: A UUID (e.g., "653e9464-54dc-4a16-809d-d863ded99228")
     - Token Key: A base64-encoded string (e.g., "jzXICyiECmYY9B6Rv0T832PDuO8LQExMaW8SlxGHdhOnafHnQa56+w==")
  5. Use --token-id for the Token ID and --token-key for the Token Key
  6. The Token Key should be kept secret (like a password)
        """,
    )

    parser.add_argument(
        "--url",
        default=os.getenv("BLOODHOUND_URL", DEFAULT_BH_URL),
        help=f"BloodHound base URL (default: {DEFAULT_BH_URL} or BLOODHOUND_URL env var)",
    )

    parser.add_argument(
        "--token-id",
        default=os.getenv("BLOODHOUND_TOKEN_ID"),
        help="BloodHound API token ID (can also use BLOODHOUND_TOKEN_ID env var)",
    )

    parser.add_argument(
        "--token-key",
        default=os.getenv("BLOODHOUND_TOKEN_KEY"),
        help="BloodHound API token key/secret (can also use BLOODHOUND_TOKEN_KEY env var)",
    )

    parser.add_argument(
        "--config",
        type=Path,
        default=ICON_CONFIG_FILE,
        help=f"Path to icons.json config file (default: {ICON_CONFIG_FILE})",
    )

    parser.add_argument(
        "--verify-ssl",
        action="store_true",
        help="Verify SSL certificates (default: False)",
    )

    args = parser.parse_args()

    # Validate API token ID and key
    if not args.token_id:
        print("[-] Error: API token ID is required")
        print("[-] Provide it with --token-id or set BLOODHOUND_TOKEN_ID environment variable")
        print("[-] See --help for instructions on how to get API tokens")
        sys.exit(1)

    if not args.token_key:
        print("[-] Error: API token key is required")
        print("[-] Provide it with --token-key or set BLOODHOUND_TOKEN_KEY environment variable")
        print("[-] See --help for instructions on how to get API tokens")
        sys.exit(1)

    # Clean the tokens: strip whitespace
    token_id = args.token_id.strip()
    token_key = args.token_key.strip()

    # Handle token_id if it contains "ID:" prefix
    if token_id.startswith("ID:"):
        token_id = token_id[3:].strip()

    # Remove any newlines from token_key
    if '\n' in token_key:
        token_key = token_key.split('\n')[0].strip()

    # Load icon configuration
    try:
        custom_icons = load_icons(args.config)
        print(f"[*] Loaded icon configuration from {args.config}")
    except FileNotFoundError as e:
        print(f"[-] {e}")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"[-] Error: Invalid JSON in {args.config}: {e}")
        sys.exit(1)

    # Validate icon structure
    if not isinstance(custom_icons, dict):
        print(f"[-] Error: Icon configuration must be a JSON object")
        sys.exit(1)

    # Register icons
    success = register_icons(args.url, token_id, token_key, custom_icons, args.verify_ssl)

    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()

