"""Interactive command-line chat for the Veldra incident response agent."""
import argparse
from agent.core import respond


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--user", required=True, help="Veldra employee ID")
    args = parser.parse_args()
    session_id = "interactive-session"
    print("Incident Response Agent (type 'exit' to quit)")
    while True:
        message = input("You: ").strip()
        if message.lower() in {"exit", "quit"}:
            break
        print("Agent:", respond(session_id, args.user, message))


if __name__ == "__main__":
    main()

