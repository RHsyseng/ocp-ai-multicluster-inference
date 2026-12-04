"""Parse container arguments, then replace this process with Gunicorn."""

import argparse
import os


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Run the organization IdP onboarding web app.")
    parser.add_argument(
        "--listen",
        default=os.environ.get("LISTEN_ADDRESS", "127.0.0.1:8383"),
        metavar="IP:PORT",
        help="Gunicorn address and port (default: LISTEN_ADDRESS or 127.0.0.1:8383)",
    )
    parser.add_argument(
        "--disable-onboard-auth",
        action="store_true",
        help="disable this app's Basic auth (use only behind a trusted auth proxy)",
    )
    args = parser.parse_args(argv)
    if not _valid_listen(args.listen):
        parser.error("--listen must be an IP address and port, for example 127.0.0.1:8383 or 0.0.0.0:8383")
    return args


def _valid_listen(value):
    import ipaddress

    try:
        address, separator, port = value.rpartition(":")
        if address.startswith("[") and address.endswith("]"):
            address = address[1:-1]
        if not separator or not address or not port.isdigit() or not 1 <= int(port) <= 65535:
            return False
        ipaddress.ip_address(address)
        return True
    except ValueError:
        return False


def main(argv=None):
    args = parse_args(argv)
    if args.disable_onboard_auth:
        os.environ["IDP_ONBOARD_AUTH_DISABLED"] = "1"

    command = [
        "python3", "-m", "gunicorn",
        "--preload",
        "--bind", args.listen,
        "--workers", "1",
        "--threads", "8",
        "--timeout", "120",
        "--no-control-socket",
        "--access-logfile", "-",
        "app:create_app()",
    ]
    os.execvp(command[0], command)


if __name__ == "__main__":
    main()
