"""New public-registry dependencies declared by a change.

Manifest contents come from git objects, never the checkout, and are treated
as untrusted input. Package manifests are parsed without running a package
manager or executing repository content.
"""

import json
import re
import urllib.parse
from pathlib import PurePosixPath
from typing import Callable, Dict, List, Optional, Tuple

Git = Callable[[List[str]], Optional[bytes]]

_NAME = re.compile(r"^[A-Za-z0-9@._+/:~-]{1,214}$")
_VERSION = re.compile(r"^[A-Za-z0-9._+:~^-]{1,100}$")
_PATH = re.compile(r"^(?!/)(?!.*//)(?!.*(?:^|/)\.{1,2}(?:/|$))[A-Za-z0-9_.@+/-]{1,300}$")
_EXACT_NPM = re.compile(r"^[v=]?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$")
_REQUIREMENTS = re.compile(r"^requirements(?:[-_.][\w.-]*)?\.txt$")
_PYPI_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_SPECIFIERS = re.compile(
    r"(?:===|==|~=|!=|<=|>=|<|>)\s*[^\s,]+(?:\s*,\s*(?:===|==|~=|!=|<=|>=|<|>)\s*[^\s,]+)*"
)
_INDEX_OPTIONS = ("-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--no-index")
_IGNORED_FOLDERS = {
    "node_modules", "vendor", ".venv", "venv", "dist", "build", "test", "tests", "__tests__", "fixtures", "testdata"
}
_MAX_MANIFESTS = 100
_MAX_BYTES = 1024 * 1024
_MAX_ITEMS = 200


def parse_package_json(text: str) -> List[Tuple[str, Optional[str]]]:
    try:
        doc = json.loads(text)
    except (TypeError, ValueError):
        return []
    if not isinstance(doc, dict):
        return []
    out = []
    seen = set()
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = doc.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if (not isinstance(name, str) or not _NAME.fullmatch(name) or not isinstance(spec, str)
                    or ":" in spec or "/" in spec or spec.startswith(".")):
                continue
            match = _EXACT_NPM.fullmatch(spec)
            version = match.group(1) if match else None
            item = (name, version)
            if item not in seen:
                seen.add(item)
                out.append(item)
    return out


def _joined_lines(text: str) -> List[str]:
    lines = []
    pending = ""
    for raw in text.splitlines():
        line = pending + raw
        if line.endswith("\\"):
            pending = line[:-1] + " "
            continue
        lines.append(line)
        pending = ""
    if pending:
        lines.append(pending)
    return lines


def parse_requirements(text: str) -> List[Tuple[str, Optional[str]]]:
    lines = _joined_lines(text)
    stripped = [line.strip() for line in lines]
    if any(line.startswith(_INDEX_OPTIONS) for line in stripped):
        return []
    out = []
    seen = set()
    for raw in stripped:
        line = re.sub(r"(?:(?<=\s)|^)#.*$", "", raw).strip()
        line = re.sub(r"\s+--hash=\S+", "", line).strip()
        line = line.split(";", 1)[0].strip()
        line = re.sub(r"\s+--\S.*$", "", line).strip()
        if (not line or line.startswith(("-", ".", "/")) or "://" in line or " @ " in line):
            continue
        match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(.*)", line)
        if not match:
            continue
        name, constraint = match.groups()
        if not _PYPI_NAME.fullmatch(name):
            continue
        constraint = constraint.strip()
        version = None
        exact = re.fullmatch(r"==\s*([^\s,]+)", constraint)
        if exact:
            candidate = exact.group(1)
            if "*" in candidate or "+" in candidate:
                version = None
            elif candidate and _VERSION.fullmatch(candidate):
                version = candidate
            else:
                continue
        elif constraint and not _SPECIFIERS.fullmatch(constraint):
            continue
        item = (name, version)
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _manifest_path(path: str) -> Optional[str]:
    if not _PATH.fullmatch(path):
        return None
    parts = PurePosixPath(path).parts
    if any(part in _IGNORED_FOLDERS for part in parts[:-1]):
        return None
    name = parts[-1]
    if name == "package.json":
        return "npm"
    if _REQUIREMENTS.fullmatch(name) or (name.endswith(".txt") and len(parts) > 1 and parts[-2] == "requirements"):
        return "pypi"
    return None


def _blob(git: Git, sha: str, path: str) -> Optional[bytes]:
    return git(["cat-file", "blob", f"{sha}:{path}"])


def _workspace_names(git: Git, head: str, paths: List[str]) -> set:
    names = set()
    for path in paths:
        parts = PurePosixPath(path).parts
        if (parts[-1] != "package.json" or not _PATH.fullmatch(path)
                or "node_modules" in parts[:-1]):
            continue
        raw = _blob(git, head, path)
        if raw is None or len(raw) > _MAX_BYTES:
            continue
        try:
            doc = json.loads(raw.decode("utf-8-sig"))
        except (UnicodeDecodeError, ValueError):
            continue
        if isinstance(doc, dict) and isinstance(doc.get("name"), str):
            names.add(doc["name"])
    return names


def _registry_settings(git: Git, head: str, paths: List[str]) -> Tuple[bool, set]:
    private = False
    scopes = set()
    for path in paths:
        name = PurePosixPath(path).name
        if name not in (".npmrc", ".yarnrc.yml") or not _PATH.fullmatch(path):
            continue
        raw = _blob(git, head, path)
        if raw is None or len(raw) > _MAX_BYTES:
            continue
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            continue
        if name == ".yarnrc.yml" and ("npmRegistryServer:" in text or "npmScopes:" in text):
            private = True
        for raw_line in text.splitlines():
            line = raw_line.strip()
            match = re.match(r"^(@[^:\s]+):registry\s*=\s*(\S+)", line)
            if match:
                scopes.add(match.group(1))
                continue
            match = re.match(r"^registry\s*=\s*(\S+)", line)
            if match:
                host = urllib.parse.urlsplit(match.group(1)).hostname
                if host not in ("registry.npmjs.org", "registry.yarnpkg.com"):
                    private = True
    return private, scopes


def added_dependencies(git: Git, base: str, head: str) -> Optional[List[Dict[str, str]]]:
    old = git(["merge-base", base, head])
    old_sha = old.decode("utf-8", errors="replace").strip() if old else base
    changed = git(["diff", "--name-only", "--no-renames", "--diff-filter=AM", "-z", old_sha, head])
    if changed is None:
        return None
    paths = [part.decode("utf-8", errors="surrogateescape") for part in changed.split(b"\0") if part]
    manifests = [path for path in paths if _manifest_path(path) is not None][: _MAX_MANIFESTS]
    if not manifests:
        return []
    listed = git(["ls-tree", "-r", "--name-only", "-z", head])
    all_paths = ([part.decode("utf-8", errors="surrogateescape") for part in listed.split(b"\0") if part]
                 if listed is not None else [])
    workspace_names = _workspace_names(git, head, all_paths)
    npm_private, private_scopes = _registry_settings(git, head, all_paths)

    found = []
    seen = set()
    for path in manifests:
        ecosystem = _manifest_path(path)
        old_raw = _blob(git, old_sha, path)
        head_raw = _blob(git, head, path)
        if head_raw is None or len(head_raw) > _MAX_BYTES:
            continue
        try:
            old_text = old_raw.decode("utf-8-sig") if old_raw is not None else ""
            head_text = head_raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            continue
        if ecosystem == "npm":
            if npm_private:
                continue
            old_items = set(parse_package_json(old_text))
            head_items = parse_package_json(head_text)
        else:
            old_items = {(re.sub(r"[-_.]+", "-", name).lower(), version)
                         for name, version in parse_requirements(old_text)}
            head_items = [(name, version) for name, version in parse_requirements(head_text)]
            head_items = [(name, version) for name, version in head_items
                          if (re.sub(r"[-_.]+", "-", name).lower(), version) not in old_items]
        if ecosystem == "npm":
            head_items = [(name, version) for name, version in head_items
                          if (name, version) not in old_items and name not in workspace_names
                          and name not in private_scopes and not name.startswith(tuple(scope + "/" for scope in private_scopes))]
        for name, version in head_items:
            item = {"ecosystem": ecosystem, "name": name, "path": path}
            if version is not None:
                item["version"] = version
            key = (ecosystem, name, version)
            if (key not in seen and _NAME.fullmatch(name) and
                    (version is None or _VERSION.fullmatch(version)) and len(found) < _MAX_ITEMS):
                seen.add(key)
                found.append(item)
    return found
