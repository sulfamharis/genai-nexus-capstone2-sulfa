"""Run a task JSON file through the agent and write replies as JSON."""
import json
import sys
from agent.core import respond


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("Usage: python run_tasks.py <tasks.json> <results.json>")
    with open(sys.argv[1], encoding="utf-8") as f:
        tasks = json.load(f)
    results = []
    for task in tasks:
        replies = [respond(task["id"], m["user"], m["text"]) for m in task["messages"]]
        results.append({"id": task["id"], "replies": replies})
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)


if __name__ == "__main__":
    main()
