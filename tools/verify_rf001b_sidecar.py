"""Offline verifier for the experimental RF-001B demonstration association."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from aural.core import AuralError, verify_detailed

SIDECAR_LIMIT = 64 * 1024
FILE_LIMIT = 64 * 1024 * 1024
TOTAL_LIMIT = 128 * 1024 * 1024
MAX_ATTACHMENTS = 16
CHUNK = 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}")
COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}")
DEVICE = re.compile(r"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]", re.I)
CLAIMS = {
    "relationship": "demonstration_only",
    "timing": "unknown",
    "audio_to_iq_lineage": "unverified",
}


def relative_parts(value):
    if type(value) is not str or len(value) > 240:
        raise ValueError("invalid relative path")
    parts = value.split("/")
    if any(
        not COMPONENT.fullmatch(part) or part.endswith(".")
        or DEVICE.fullmatch(part.split(".")[0])
        for part in parts
    ):
        raise ValueError("unsafe relative path")
    return parts


def exact_fields(value, fields):
    if not isinstance(value, dict) or value.keys() != set(fields.split()):
        raise ValueError("unexpected or missing sidecar fields")


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON member")
        obj[key] = value
    return obj


def integer(value):
    if not re.fullmatch(r"0|[1-9][0-9]{0,8}", value):
        raise ValueError("invalid integer")
    return int(value)


def reject_number(value):
    raise ValueError("unsupported JSON number")


def validate_digest(value):
    if type(value) is not str or not SHA256.fullmatch(value):
        raise ValueError("invalid SHA-256")


def load_sidecar(path):
    with open(path, "rb") as source:
        data = source.read(SIDECAR_LIMIT + 1)
    if len(data) > SIDECAR_LIMIT:
        raise ValueError("sidecar exceeds byte limit")
    doc = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                     parse_int=integer, parse_float=reject_number,
                     parse_constant=reject_number)
    exact_fields(doc, "profile claims core attachments")
    if doc["profile"] != "aural-rf001b-demonstration/1" or doc["claims"] != CLAIMS:
        raise ValueError("unsupported profile or claims")
    core = doc["core"]
    exact_fields(core, "path format version manifest_sha256 original_path audio_sha256 audio_bytes")
    relative_parts(core["path"])
    if (core["format"], core["version"], core["original_path"]) != (
        "org.aural.audio-evidence", "0.2-draft", "audio/original.wav"
    ):
        raise ValueError("unsupported Core binding")
    validate_digest(core["manifest_sha256"])
    validate_digest(core["audio_sha256"])
    validate_size(core["audio_bytes"])

    attachments = doc["attachments"]
    if not isinstance(attachments, list) or not 1 <= len(attachments) <= MAX_ATTACHMENTS:
        raise ValueError("invalid attachment count")
    paths = set()
    total = 0
    for attachment in attachments:
        exact_fields(attachment, "path bytes sha256")
        relative_parts(attachment["path"])
        validate_digest(attachment["sha256"])
        validate_size(attachment["bytes"])
        key = attachment["path"].casefold()
        if key in paths:
            raise ValueError("duplicate attachment path")
        paths.add(key)
        total += attachment["bytes"]
    if total > TOTAL_LIMIT:
        raise ValueError("aggregate attachment limit exceeded")
    return doc


def validate_size(value):
    if type(value) is not int or not 0 <= value <= FILE_LIMIT:
        raise ValueError("invalid byte length")


def checked_stat(path, predicate):
    entry = path.lstat()
    reparse = getattr(entry, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    if reparse or not predicate(entry.st_mode):
        raise ValueError("path contains a link, reparse point or unexpected file type")
    return entry


def inspect_path(root, parts):
    checked_stat(root, stat.S_ISDIR)
    for part in parts[:-1]:
        root /= part
        checked_stat(root, stat.S_ISDIR)
    leaf = root / parts[-1]
    return leaf, checked_stat(leaf, stat.S_ISREG)


def fingerprint(entry):
    return (entry.st_dev, entry.st_ino, entry.st_mode, entry.st_size,
            entry.st_mtime_ns, entry.st_ctime_ns)


@contextmanager
def open_evidence(root, relative):
    parts = relative_parts(relative)
    path, before = inspect_path(root, parts)
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0)
             | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(os.open(path, flags), "rb") as source:
        opened = os.fstat(source.fileno())
        if fingerprint(opened) != fingerprint(before):
            raise ValueError("file changed during open")
        yield source, opened.st_size
        _, after = inspect_path(root, parts)
        if fingerprint(opened) != fingerprint(after) or fingerprint(opened) != fingerprint(
            os.fstat(source.fileno())
        ):
            raise ValueError("file changed during verification")


def attachment_status(root, item):
    try:
        with open_evidence(root, item["path"]) as (source, size):
            if size != item["bytes"]:
                return "size_mismatch"
            digest = hashlib.sha256()
            remaining = size
            while remaining:
                block = source.read(min(CHUNK, remaining))
                if not block:
                    return "size_mismatch"
                remaining -= len(block)
                digest.update(block)
            if source.read(1):
                return "size_mismatch"
            return "verified" if digest.hexdigest() == item["sha256"] else "digest_mismatch"
    except FileNotFoundError:
        return "missing"
    except (OSError, ValueError):
        return "unavailable"


def verify_association(doc, core_root, attachment_root):
    core = doc["core"]
    try:
        with open_evidence(core_root, core["path"]) as (source, size):
            if size > FILE_LIMIT:
                raise ValueError("Core package exceeds demonstration cap")
            observed = verify_detailed(source)
            core_status = "verified" if all(
                observed[key] == value for key, value in core.items() if key != "path"
            ) else "binding_mismatch"
    except FileNotFoundError:
        core_status = "missing"
    except AuralError:
        core_status = "invalid_core"
    except (ValueError, OSError):
        core_status = "unavailable"
    results = [
        {"path": item["path"], "status": attachment_status(attachment_root, item)}
        for item in doc["attachments"]
    ]
    return {"claims": doc["claims"], "core": core_status, "attachments": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sidecar", type=Path)
    parser.add_argument("--core-root", type=Path, required=True)
    parser.add_argument("--attachment-root", type=Path, required=True)
    args = parser.parse_args()
    try:
        doc = load_sidecar(args.sidecar)
        result = verify_association(doc, args.core_root.absolute(), args.attachment_root.absolute())
    except (ValueError, OSError, RecursionError) as exc:
        print(json.dumps({"error": str(exc)}))
        return 2
    print(json.dumps(result, indent=2))
    return int(result["core"] != "verified" or any(
        item["status"] != "verified" for item in result["attachments"]
    ))


if __name__ == "__main__":
    raise SystemExit(main())
