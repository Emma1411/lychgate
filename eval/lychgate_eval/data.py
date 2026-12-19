import gzip
import json
import os


def _open(path):
    return gzip.open(path, "rt") if path.endswith(".gz") else open(path)


def _find(directory, name):
    for cand in (name, name + ".gz"):
        p = os.path.join(directory, cand)
        if os.path.exists(p):
            return p
    raise FileNotFoundError(os.path.join(directory, name))


def iter_events(directory):
    with _open(_find(directory, "events.jsonl")) as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def load_json(directory, name):
    with _open(_find(directory, name)) as f:
        return json.load(f)