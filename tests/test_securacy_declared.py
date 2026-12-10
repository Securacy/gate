"""What a change declares in its manifests, read from real git commits."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import securacy_declared as declared  # noqa: E402


def _git(ws):
    def run(args):
        proc = subprocess.run(["git", *args], cwd=str(ws), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return proc.stdout if proc.returncode == 0 else None
    return run


def _commit(ws, files):
    for path, text in files.items():
        target = ws / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=str(ws), check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
                    "commit", "-qm", "c", "--allow-empty"], cwd=str(ws), check=True)
    return _git(ws)(["rev-parse", "HEAD"]).decode().strip()


def added(ws, before, after):
    subprocess.run(["git", "init", "-q"], cwd=str(ws), check=True)
    base = _commit(ws, before)
    head = _commit(ws, after)
    return declared.added_dependencies(_git(ws), base, head)


def pkg(deps, name="app"):
    return json.dumps({"name": name, "dependencies": deps})


def names(items):
    return sorted((i["name"], i.get("version")) for i in items)


def test_only_what_the_change_adds_is_listed(tmp_path):
    out = added(tmp_path, {"package.json": pkg({"lodash": "4.17.21"})},
                {"package.json": pkg({"lodash": "4.17.21", "left-pad": "1.3.0", "zzq-nope": "^1.0.0"})})
    assert names(out) == [("left-pad", "1.3.0"), ("zzq-nope", None)]
    assert {i["ecosystem"] for i in out} == {"npm"} and {i["path"] for i in out} == {"package.json"}


def test_dependencies_that_are_not_from_the_registry_are_left_out(tmp_path):
    deps = {"a": "file:../a", "b": "workspace:*", "c": "git+https://github.com/x/y.git", "d": "user/repo",
            "e": "npm:left-pad@1.3.0", "f": "https://example.com/f.tgz", "ws-lib": "*"}
    after = {"package.json": pkg(deps), "packages/ws-lib/package.json": pkg({}, name="ws-lib")}
    assert added(tmp_path, {}, after) == []


def test_a_private_registry_turns_npm_off(tmp_path):
    after = {".npmrc": "registry=https://npm.internal.example/\n", "package.json": pkg({"zzq-nope": "1.0.0"})}
    assert added(tmp_path, {}, after) == []


def test_a_private_scope_is_left_out_and_the_rest_is_checked(tmp_path):
    after = {".npmrc": "@acme:registry=https://npm.internal.example/\n",
             "package.json": pkg({"@acme/ui": "1.0.0", "zzq-nope": "1.0.0"})}
    assert names(added(tmp_path, {}, after)) == [("zzq-nope", "1.0.0")]


def test_requirement_lines():
    text = "\n".join([
        "# comment", "zzq-nope==1.0.0", "requests[security]>=2.0  # why", 'pywin32==306; sys_platform == "win32"',
        "torch==2.1.0+cu118", "django==4.*", "flask", "-r other.txt", "-e .", "./local/thing",
        "git+https://github.com/x/y.git", "mypkg @ https://example.com/mypkg.tar.gz",
        "six==1.16.0 \\", "    --hash=sha256:abc"])
    assert declared.parse_requirements(text) == [
        ("zzq-nope", "1.0.0"), ("requests", None), ("pywin32", "306"), ("torch", None), ("django", None),
        ("flask", None), ("six", "1.16.0")]


@pytest.mark.parametrize(("line", "expected"), [
    ("zzq-nope == 1.0.0", [("zzq-nope", "1.0.0")]),
    ("zzq-nope== 1.0.0", [("zzq-nope", "1.0.0")]),
    ("zzq-nope==1.0.0 --config-settings=x=1", [("zzq-nope", "1.0.0")]),
    ("zzq-nope==1.0.0,!=1.0.1", [("zzq-nope", None)]),
])
def test_requirement_constraints_allow_spacing_and_other_valid_constraints(line, expected):
    assert declared.parse_requirements(line) == expected


def test_a_requirements_file_with_its_own_index_is_left_out():
    assert declared.parse_requirements("--extra-index-url https://pypi.internal.example/\nzzq-nope==1.0.0\n") == []


def test_test_data_and_installed_packages_are_ignored(tmp_path):
    after = {"tests/fixtures/package.json": pkg({"fake-one": "1.0.0"}),
             "node_modules/x/package.json": pkg({"fake-two": "1.0.0"})}
    assert added(tmp_path, {}, after) == []


def test_a_broken_manifest_is_not_an_error(tmp_path):
    assert added(tmp_path, {}, {"package.json": "{not json"}) == []


def test_commits_that_cannot_be_read_give_none(tmp_path):
    added(tmp_path, {}, {})
    assert declared.added_dependencies(_git(tmp_path), "0" * 40, "1" * 40) is None


def test_utf8_bom_manifests_are_read(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=str(tmp_path), check=True)
    (tmp_path / "package.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=str(tmp_path), check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
                    "commit", "-qm", "c", "--allow-empty"], cwd=str(tmp_path), check=True)
    git = _git(tmp_path)
    base = git(["rev-parse", "HEAD"]).decode().strip()

    (tmp_path / "package.json").write_text(pkg({"zzq-nope": "1.0.0"}), encoding="utf-8-sig")
    (tmp_path / "requirements.txt").write_text("zzq-pypi==2.0.0\n", encoding="utf-8-sig")
    subprocess.run(["git", "add", "-A"], cwd=str(tmp_path), check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
                    "commit", "-qm", "c"], cwd=str(tmp_path), check=True)
    head = git(["rev-parse", "HEAD"]).decode().strip()
    assert names(declared.added_dependencies(git, base, head)) == [
        ("zzq-nope", "1.0.0"), ("zzq-pypi", "2.0.0")]


def test_no_manifest_change_stops_before_listing_or_reading_repository_files():
    calls = []

    def git(args):
        calls.append(args)
        if args[0] == "merge-base":
            return b"a" * 40
        if args[0] == "diff":
            return b"src/app.py\0"
        raise AssertionError(args)

    assert declared.added_dependencies(git, "a" * 40, "b" * 40) == []
    assert calls == [
        ["merge-base", "a" * 40, "b" * 40],
        ["diff", "--name-only", "--no-renames", "--diff-filter=AM", "-z", "a" * 40, "b" * 40],
    ]
