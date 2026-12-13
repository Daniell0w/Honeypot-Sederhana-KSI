import json
from collections import Counter
from pathlib import Path

LOG_FILE = Path(__file__).resolve().parent / "logs" / "honeypot.jsonl"


def main() -> None:
    if not LOG_FILE.exists():
        print("Belum ada log yang tercatat di logs/honeypot.jsonl")
        return

    events = []
    with LOG_FILE.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))

    if not events:
        print("File log masih kosong.")
        return

    event_counts = Counter(e.get("event", "unknown") for e in events)
    ip_counts = Counter(e.get("ip", "unknown") for e in events)
    login_attempts = [e for e in events if e.get("event") == "login_attempt"]
    user_counts = Counter(e.get("username", "") for e in login_attempts)

    print(f"Total event tercatat : {len(events)}")
    print(f"Ringkasan event      : {dict(event_counts)}")
    print(f"Top 5 IP             : {ip_counts.most_common(5)}")
    print(f"Top 5 Username       : {user_counts.most_common(5)}")
    print("\n--- 10 Percobaan Login Terakhir ---")
    for entry in login_attempts[-10:]:
        print(
            f"[{entry.get('timestamp')}] IP={entry.get('ip')} "
            f"path={entry.get('path')} user={entry.get('username')!r} "
            f"pass={entry.get('password')!r}"
        )


if __name__ == "__main__":
    main()
