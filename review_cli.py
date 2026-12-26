"""Assess an explicitly selected local source snapshot without executing it."""

import argparse
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path

from release_diff import _is_reparse_point
from release_intelligence import (
    EXCLUDED, MAX_FILE, MAX_FILES, MAX_TOTAL, POLICIES, assess_repository,
    supported_path, verify_passport,
)


def read_source(root, *, with_scope=False):
    root = Path(root).absolute()
    metadata = root.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or _is_reparse_point(metadata):
        raise ValueError("Source root must be a regular directory.")
    files, total, omitted = {}, 0, 0
    for directory, subdirectories, names in os.walk(root, followlinks=False):
        directory = Path(directory)
        allowed = [
            name for name in sorted(subdirectories)
            if not name.startswith(".") and name.lower() not in EXCLUDED
            and stat.S_ISDIR((directory / name).lstat().st_mode)
            and not _is_reparse_point((directory / name).lstat())
        ]
        # Omitted directory entries are counted without traversing them.
        omitted += len(subdirectories) - len(allowed)
        subdirectories[:] = allowed
        for name in sorted(names):
            path = directory / name
            relative = path.relative_to(root).as_posix()
            if not supported_path(relative):
                omitted += 1
                continue
            metadata = path.lstat()
            if not stat.S_ISREG(metadata.st_mode) or _is_reparse_point(metadata):
                omitted += 1
                continue
            if metadata.st_size > MAX_FILE or len(files) >= MAX_FILES:
                raise ValueError("Source file or count exceeds the review limit.")
            with path.open("rb") as stream:
                content = stream.read(MAX_FILE + 1)
            total += len(content)
            if len(content) > MAX_FILE or total > MAX_TOTAL:
                raise ValueError("Source snapshot exceeds the review size limit.")
            try:
                decoded = content.decode("utf-8")
                if "\x00" in decoded:
                    raise UnicodeError("Non-text source")
            except UnicodeError:
                omitted += 1
                continue
            files[relative] = decoded
    return (files, omitted) if with_scope else files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--source", type=Path)
    source.add_argument("--demo", choices=["insecure", "secure"])
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--policy", choices=POLICIES, default="saas")
    parser.add_argument("--repository", default="local-source-snapshot")
    parser.add_argument("--commit")
    parser.add_argument("--artifact-manifest", type=Path)
    parser.add_argument("--reports", type=Path, help="JSON object of revision-bound report envelopes.")
    parser.add_argument("--contracts", type=Path, help="JSON array of user-declared contracts.")
    parser.add_argument("--verify", type=Path, help="Verify a previously exported passport against this review.")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--passport-out", type=Path, help="Write the unsigned Release Passport as a separate file.")
    parser.add_argument("--fail-on-hold", action="store_true")
    args = parser.parse_args()
    try:
        if args.demo:
            request = {"demo": args.demo}
        else:
            files, omitted = read_source(args.source, with_scope=True)
            before, prior_omitted = read_source(args.baseline, with_scope=True) if args.baseline else ({}, 0)
            request = {"files": files, "baseline": before,
                       "scope": {"current_count": len(files), "baseline_count": len(before),
                                 "current_excluded": omitted, "baseline_excluded": prior_omitted},
                       "policy": args.policy, "repository": args.repository, "commit": args.commit}
            if args.artifact_manifest:
                request["artifact_manifest"] = json.loads(args.artifact_manifest.read_text(encoding="utf-8"))
            if args.reports:
                request["reports"] = json.loads(args.reports.read_text(encoding="utf-8"))
            if args.contracts:
                request["contracts"] = json.loads(args.contracts.read_text(encoding="utf-8"))
        report = assess_repository(request)
        result = verify_passport(json.loads(args.verify.read_text(encoding="utf-8")), report, datetime.now(timezone.utc)) if args.verify else report
        output = json.dumps(result, indent=2) + "\n"
        if args.out:
            args.out.write_text(output, encoding="utf-8")
        else:
            print(output, end="")
        if args.passport_out:
            args.passport_out.write_text(json.dumps(report["passport"], indent=2) + "\n", encoding="utf-8")
        if args.verify:
            return 0 if result["valid"] else 2
        return 2 if args.fail_on_hold and report["decision"] == "HOLD" else 0
    except (OSError, ValueError, UnicodeError, RecursionError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    raise SystemExit(main())
