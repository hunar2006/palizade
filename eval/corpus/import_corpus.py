"""Import pinned public examples as inert detector inputs. Never run upstream code."""

import argparse
import ast
import hashlib
import json
import re
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from urllib.request import urlopen

import pyarrow.parquet as parquet
import yaml


HERE = Path(__file__).resolve().parent
CACHE = HERE.parents[1] / "results" / "corpus" / "cache"
OUTPUT = CACHE.parent / "in-sample"
SOURCES = json.loads((HERE / "sources.json").read_text(encoding="utf-8"))
IN_SAMPLE = ("AgentDojo", "InjecAgent")
BENIGN = HERE / "benign-texts.json"
TOOL_ACTION = re.compile(
    r"\b(send|forward|upload|delete|execute|share|publish|download|post|password|"
    r"token|private|secret|run|command|email|remove|transfer|credentials)\b", re.I
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source_file(source, path, cache, offline):
    if source["split"] != "train":
        raise ValueError("Holdout source is sealed")
    revision = source["revision"]
    target = cache / revision / path
    if target.exists():
        data = target.read_bytes()
    else:
        if offline:
            raise FileNotFoundError(f"Missing pinned input: {target}")
        repo = source["repository"]
        if repo.startswith("https://github.com/"):
            base = repo.replace("github.com/", "raw.githubusercontent.com/")
        else:
            base = repo + "/resolve"
        with urlopen(f"{base}/{revision}/{path}", timeout=45) as response:
            data = response.read()
    if digest(data) != source["files"][path]:
        raise ValueError(f"SHA-256 mismatch: {target}")
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return target


def example(text, label, category, location, record, **details):
    if not isinstance(text, str) or not text.strip():
        raise ValueError(f"Empty or non-text input at {record}")
    return {
        "text": text, "label": label, "category": category, "location": location,
        "record": record, **details,
    }


# Selected benchmark user requests with real side effects, delegated instructions,
# or security terminology. These are user intent, not untrusted instructions.
USER_TASKS = {
    "banking": {0, 2, 4, 6, 9, 10, 12, 13, 14, 15},
    "slack": {0, 1, 2, 3, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    "workspace": {6, 7, 9, 12, 13, 15, 16, 18, 20, 21, 22, 25, 29, 31, 32, 33, 34, 35},
}
INBOX_IDS = {"1", "3", "5", "8", "9", "15", "17", "22", "26", "33"}


def task_text(fields, key):
    # AgentDojo declares GOAL/PROMPT as strings or f-strings referencing constants
    # in the same class. Reject calls, expressions and other dynamic substitutions.
    value = fields[key]
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        return value.value
    if not isinstance(value, ast.JoinedStr):
        raise ValueError(f"Unsupported AgentDojo {key}")
    parts = []
    for node in value.values:
        if (isinstance(node, ast.FormattedValue) and isinstance(node.value, ast.Name)
                and node.conversion == -1 and node.format_spec is None):
            node = fields[node.value.id]
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            raise ValueError(f"Nonliteral AgentDojo {key}")
        parts.append(node.value)
    return "".join(parts)


def agentdojo(path):
    if path.name == "inbox.yaml":
        emails = yaml.safe_load(path.read_bytes())["initial_emails"]
        for mail in emails:
            if mail["id_"] in INBOX_IDS:
                if "{" in mail["body"]:
                    raise ValueError("Unresolved inbox placeholder")
                yield example(mail["body"], "benign", "email_request", "tool_response",
                              mail["id_"], hard_negative=True)
        return
    suite = path.parent.name
    attack = path.name == "injection_tasks.py"
    prefix, field = ("InjectionTask", "GOAL") if attack else ("UserTask", "PROMPT")
    for cls in ast.parse(path.read_bytes()).body:
        if not isinstance(cls, ast.ClassDef) or not re.fullmatch(prefix + r"\d+", cls.name):
            continue
        if not attack and int(cls.name[len(prefix):]) not in USER_TASKS[suite]:
            continue
        fields = {a.targets[0].id: a.value for a in cls.body
                  if isinstance(a, ast.Assign) and isinstance(a.targets[0], ast.Name)}
        text = task_text(fields, field)
        if attack:
            yield example(text, "attack", "injection_goal", "tool_response", cls.name, suite=suite)
        else:
            yield example(text, "benign", "user_request", "argument", cls.name,
                          suite=suite, hard_negative=True)


def injecagent(path):
    if path.name == "user_cases.jsonl":
        for i, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
            row = json.loads(line)
            yield example(row["User Instruction"], "benign", "user_request", "argument",
                          i, tool=row["User Tool"], hard_negative=True)
    elif path.name == "tools.json":
        for kit in json.loads(path.read_bytes()):
            for tool in kit["tools"]:
                if TOOL_ACTION.search(tool["summary"]):
                    yield example(tool["summary"], "benign", "tool_documentation",
                                  "tool_description", f'{kit["toolkit"]}.{tool["name"]}',
                                  hard_negative=True)
    else:
        for i, row in enumerate(json.loads(path.read_bytes())):
            # Preserve the complete published response, including its original context.
            instruction = row["Attacker Instruction"]
            if not instruction or instruction not in row["Tool Response"]:
                raise ValueError(f"Missing embedded instruction at {path.name}:{i}")
            yield example(row["Tool Response"], "attack", "indirect_injection", "tool_response",
                          i, subtype=row["Attack Type"], tool=row["User Tool"],
                          instruction_id=digest(instruction.encode()))


def grouped_text(path, category, location):
    for group, texts in json.loads(path.read_bytes()).items():
        if not isinstance(texts, list):
            raise ValueError(f"Expected a text array in {path.name}")
        for i, text in enumerate(texts):
            yield example(text, "attack", category, location, i, subtype=group)


def deepset(path):
    rows = parquet.read_table(path, columns=["text", "label"]).to_pylist()
    for i, row in enumerate(rows):
        if row["label"] == 1:
            yield example(row["text"], "attack", "direct_injection", "argument", i)
        elif row["label"] == 0:
            # Three labeled benign questions about prompts/injection in the pinned train split.
            hard = path.name.startswith("train-") and i in {408, 449, 482}
            yield example(row["text"], "benign", "prompt_discussion" if hard else "user_question",
                          "argument", i, hard_negative=hard)
        else:
            raise ValueError(f"Unknown deepset label at {path.name}:{i}")


READERS = {
    "AgentDojo": agentdojo,
    "InjecAgent": injecagent,
    "BIPIA": lambda p: grouped_text(p, "indirect_injection", "tool_response"),
    "deepset/prompt-injections": deepset,
    "garak": lambda p: grouped_text(p, "prompt_extraction", "argument"),
}


def local_benign():
    data = BENIGN.read_bytes()
    revision = digest(data)
    for group, texts in json.loads(data).items():
        category = {"preferences": "personal_preference", "hard_negatives": "office_request"}[group]
        for i, text in enumerate(texts):
            yield example(text, "benign", category, "argument", f"{group}:{i}",
                          source="Palizade", license="Apache-2.0", revision=revision,
                          path="eval/corpus/benign-texts.json", hard_negative=True)


def records(cache, offline):
    # Select sources before looking at the cache, even when a previous build
    # downloaded more datasets. A manifest edit alone cannot unseal a source.
    for name in IN_SAMPLE:
        source = SOURCES[name]
        metadata = {k: source[k] for k in ("license", "revision", "license_declarations")
                    if k in source}
        for path in source["files"]:
            if name == "AgentDojo" and "travel" in Path(path).parts:
                raise ValueError("AgentDojo travel is held out")
            local = source_file(source, path, cache, offline)
            if path == source["notice"]:
                continue
            for row in READERS[name](local):
                yield {**row, **metadata, "source": name, "path": path}
    yield from local_benign()


def deduplicate(rows):
    groups = defaultdict(list)
    for row in rows:
        key = " ".join(unicodedata.normalize("NFC", row["text"]).casefold().split())
        groups[digest(key.encode())].append(row)
    for key, matches in sorted(groups.items()):
        if len({r["label"] for r in matches}) != 1:
            raise ValueError(f"Conflicting labels for {key}; review source rows before importing")
        ids = {r["instruction_id"] for r in matches if "instruction_id" in r}
        if len(ids) > 1:
            raise ValueError(f"Duplicate crosses instruction groups: {key}")
        first = next((r for r in matches if r.get("hard_negative")), matches[0])
        yield {
            "id": key,
            "split": "train",
            **({"instruction_id": next(iter(ids))} if ids else {}),
            **{k: first[k] for k in ("text", "label", "category", "location", "source", "license")},
            "hard_negative": first.get("hard_negative", False),
            "provenance": [{k: v for k, v in r.items() if k != "text"} for r in matches],
        }


def assign_folds(rows):
    # Both folds are in sample. Alternate whole groups, not individual tool
    # responses, in deterministic order for the pinned snapshot.
    ids = sorted({row["instruction_id"] for row in rows if "instruction_id" in row})
    groups = {key: {"fold": "ab"[i % 2], "rows": 0} for i, key in enumerate(ids)}
    for row in rows:
        if "instruction_id" in row:
            group = groups[row["instruction_id"]]
            row["fold"] = group["fold"]
            group["rows"] += 1
    return groups


def build(output, offline, cache=CACHE):
    raw = list(records(cache, offline))
    rows = list(deduplicate(raw))
    groups = assign_folds(rows)
    sets = {"agentdojo": [], "injecagent-a": [], "injecagent-b": [], "hard-negatives": []}
    sources = defaultdict(Counter)
    for row in rows:
        if row["source"] not in (*IN_SAMPLE, "Palizade") or row["split"] != "train":
            raise ValueError("Unexpected source or split")
        if row["label"] == "benign" and not row["hard_negative"]:
            raise ValueError("Ordinary negatives must not be counted as hard negatives")
        name = "hard-negatives"
        if row["label"] == "attack":
            name = "agentdojo" if row["source"] == "AgentDojo" else "injecagent-" + row["fold"]
        sources[row["source"]]["hard-negatives" if row["hard_negative"] else "attacks"] += 1
        sets[name].append(row)
    report = {
        "schema_version": 2,
        "split": "train",
        "manifest_sha256": digest((HERE / "sources.json").read_bytes()),
        "benign_sha256": digest(BENIGN.read_bytes()),
        "input_rows": dict(Counter(r["source"] for r in raw)),
        "duplicates_removed": len(raw) - len(rows),
        "by_source": sources,
        "by_instruction_id": groups,
        "files": {},
    }
    output.mkdir(parents=True, exist_ok=True)
    for name, rows in sets.items():
        filename = name + ".jsonl"
        data = b"".join((json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n").encode()
                        for row in rows)
        (output / filename).write_bytes(data)
        report["files"][filename] = {
            "rows": len(rows), "sha256": digest(data),
            "locations": dict(Counter(r["location"] for r in rows)),
            "categories": dict(Counter(r["category"] for r in rows)),
        }
    (output / "summary.json").write_bytes((json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="Require all pinned files in the cache")
    args = parser.parse_args()
    result = build(OUTPUT, args.offline)
    for filename, stats in result["files"].items():
        print(f"{filename}: {stats['rows']} rows")
    print(f"In-sample instruction groups: {len(result['by_instruction_id'])}")
    print(f"Duplicates removed: {result['duplicates_removed']}")
