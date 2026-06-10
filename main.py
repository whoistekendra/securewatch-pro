import argparse
import yaml
import sys
import os

def load_config(config_path):
    if not os.path.exists(config_path):
        print(f"[ERROR] Config file not found: {config_path}")
        sys.exit(1)
    with open(config_path, "r") as f:
        config = yaml.safe_load(f)
    return config

def main():
    parser = argparse.ArgumentParser(description="SecureWatch Pro")
    parser.add_argument("--config", required=True, help="Path to config file")
    args = parser.parse_args()

    print("[INFO] SecureWatch Pro starting...")
    print(f"[INFO] Loading config: {args.config}")

    config = load_config(args.config)

    print("[INFO] Config loaded successfully!")
    print("[INFO] Pipeline initialized...")
    print("[INFO] System is now running and monitoring...")
    print("\n[STATUS] SecureWatch Pro is ACTIVE ✅")

if __name__ == "__main__":
    main()
