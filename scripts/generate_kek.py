"""Development-only utility to generate a 256-bit Base64 KEK.

Usage:
    .\venv\Scripts\python.exe scripts\generate_kek.py

Copy the printed value into your local .env file as KEK_BASE64.
Never commit .env or generated keys to version control.
"""

from app.security.crypto.key_manager import generate_kek_base64


def main() -> None:
    print("Generated 256-bit Development KEK (store in .env as KEK_BASE64):")
    print(f"KEK_BASE64={generate_kek_base64()}")
    print("KEK_VERSION=1")


if __name__ == "__main__":
    main()
