"""The CI and release workflows: every action pinned to a commit, one publish path.

A moving tag (`@v4`) can be retargeted, and the release job holds `id-token: write` for
PyPI trusted publishing: whoever moves the tag could mint the OIDC token and publish
amazing-gmail-mcp. So every `uses:` is a full commit SHA with its `# vX.Y.Z` comment,
Dependabot moves the pins weekly, and release-please.yml's chained job is the only publisher.

More invariants of the release workflow. release-please-action gets no `release-type` input,
so it reads release-please-config.json and the manifest (with the input it builds its config
from the inputs alone, and a breaking change would cut 1.0.0). The distributions are built in a
`build` job that cannot mint the OIDC token and runs nothing but `uv build`, because that
installs and runs the build backend from PyPI; the `publish` job, the only one with
`id-token: write`, checks nothing out and builds nothing: it downloads, by artifact ID, exactly
what `build` uploaded (a replaced artifact gets a new ID) and runs `uv publish`, and only after
a `verify` job, with no permissions, installs each distribution and imports the server (the
only check of those files: release PRs start no CI). The release jobs run setup-uv with
`enable-cache: false`, so none restores a cache another job saved, and with
`version: latest-known` + `require-checksums: true` and no `checksum:` override, so the uv they
run is one whose SHA-256 ships inside the pinned setup-uv.

And four that keep the rest honest: CI keys the uv cache on uv.lock (release-please rewrites
pyproject.toml on every release), the smoke test imports the server with runtime dependencies
only and builds and uploads the distributions as the release's build job does, CI's `verify`
job runs the release's `verify` step for step on that artifact, and release-please takes
versions and changelog from commits, never from a PR body.
Dependabot moves all the pins in one PR, a week after each release.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml"))
RELEASE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release-please.yml"
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
_USES_RE = re.compile(r"^\s*-?\s*uses:\s*(\S+)(.*)$", re.MULTILINE)
_PINNED_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}")
_VERSION_COMMENT_RE = re.compile(r"\s+# v[0-9]+\.[0-9]+\.[0-9]+")
# The workflows are block YAML with 2-space indents: a job id sits at 2 spaces under `jobs:`,
# a step's `- ` at 6. The regex helpers read the text as written (comments, step order, the
# `# vX.Y.Z` after a pin); permissions and the artifact handoff are read from the parsed YAML,
# where every spelling of a value means the same thing.
_JOB_KEY_RE = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$", re.MULTILINE)
_STEP_START_RE = re.compile(r"^      - ", re.MULTILINE)
_ENABLE_CACHE_FALSE_RE = re.compile(r"^\s+enable-cache:\s*false\s*$", re.MULTILINE)
_RUN_RE = re.compile(r"^\s+-?\s*run:\s*(.+?)\s*$", re.MULTILINE)
_SETUP_UV = "astral-sh/setup-uv@"
_RELEASE_GATE = "if: ${{ needs.release-please.outputs.releases_created == 'true' }}"
# The jobs between a release and PyPI: `build` makes the distributions, `verify` imports them,
# `publish` uploads them.
RELEASE_JOBS = ("build", "verify", "publish")
# Every job that installs the uv a release runs: the release jobs, and the CI jobs that exercise
# the same setup on every PR.
CHECKSUMMED_UV_JOBS = [
    *((RELEASE_WORKFLOW, job) for job in RELEASE_JOBS),
    (CI_WORKFLOW, "smoke-test"),
    (CI_WORKFLOW, "verify"),
]
# The step before each download by ID: an empty ID would make download-artifact fetch every
# artifact of the run.
_ID_GUARD = "echo \"$ARTIFACT_ID\" | grep -qxE '[0-9]+'"


def _jobs(text: str) -> dict[str, str]:
    """The `jobs:` section as {job id: its block}."""
    _, sep, section = text.partition("\njobs:\n")
    assert sep, "no top-level `jobs:` section"
    keys = list(_JOB_KEY_RE.finditer(section))
    ends = [key.start() for key in keys[1:]] + [len(section)]
    return {key.group(1): section[key.end() : end] for key, end in zip(keys, ends, strict=True)}


def _steps(job: str) -> list[str]:
    """A job block's steps, each from its `- ` to the next one."""
    starts = [match.start() for match in _STEP_START_RE.finditer(job)]
    return [job[start:end] for start, end in zip(starts, starts[1:] + [len(job)], strict=True)]


def _runs(job: str) -> list[str]:
    """A job's one-line `run:` commands, in order (a `run: |` block would show up as `|`)."""
    return _RUN_RE.findall(job)


def _actions(job: str) -> list[str]:
    """The actions a job uses, in order, without their `@<sha>`."""
    return [action.partition("@")[0] for action, _ in _USES_RE.findall(job)]


def _workflow(path: Path) -> dict[str, Any]:
    """A workflow file, parsed."""
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(doc, dict), path.name
    return doc


def _assert_hands_off_dist_by_id(workflow: Path, producer: str, consumer: str) -> None:
    """`producer` uploads dist/ right after `uv build` and exports the artifact's ID; `consumer`
    downloads exactly that ID. By name, a step that runs after the upload could delete the
    artifact and upload another under the same name; by ID, the download then fails."""
    jobs = _workflow(workflow)["jobs"]
    where = f"{workflow.name}: {producer} -> {consumer}"
    steps = jobs[producer]["steps"]
    uploads = [i for i, step in enumerate(steps) if str(step.get("uses", "")).startswith("actions/upload-artifact@")]
    assert len(uploads) == 1, f"{where}: {producer} uploads one artifact"
    (index,) = uploads
    upload = steps[index]
    assert index > 0 and steps[index - 1].get("run") == "uv build", (
        f"{where}: the upload is the step right after `uv build`, before anything else can write to dist/"
    )
    assert upload["with"]["path"] == "dist/", where
    assert upload["with"]["if-no-files-found"] == "error", f"{where}: an empty upload must fail {producer}"
    assert upload.get("id"), f"{where}: the upload step needs an id to export the artifact's ID"
    expected_output = "${{ steps." + upload["id"] + ".outputs.artifact-id }}"
    assert jobs[producer].get("outputs", {}).get("artifact-id") == expected_output, (
        f"{where}: {producer} exports the uploaded artifact's ID"
    )

    downloads = [
        step for step in jobs[consumer]["steps"] if str(step.get("uses", "")).startswith("actions/download-artifact@")
    ]
    assert len(downloads) == 1, f"{where}: {consumer} downloads one artifact"
    consumer_steps = jobs[consumer]["steps"]
    first_download = consumer_steps.index(downloads[0])
    expected_id = "${{ needs." + producer + ".outputs.artifact-id }}"
    assert first_download > 0 and consumer_steps[first_download - 1] == {
        "env": {"ARTIFACT_ID": expected_id},
        "run": _ID_GUARD,
    }, f"{where}: {consumer} checks the ID is a number right before the download (empty downloads everything)"
    assert downloads[0]["with"] == {
        "artifact-ids": "${{ needs." + producer + ".outputs.artifact-id }}",
        "path": "dist/",
    }, f"{where}: download by the ID {producer} exported, never by name"
    needs = jobs[consumer]["needs"]
    assert producer in ([needs] if isinstance(needs, str) else needs), f"{where}: {consumer} needs {producer}"


def _can_mint_oidc(permissions: object) -> bool:
    """Whether a `permissions:` value grants `id-token: write`: a map, or the `write-all` shorthand."""
    if permissions == "write-all":
        return True
    return isinstance(permissions, dict) and permissions.get("id-token") == "write"


def test_there_are_workflows_to_check() -> None:
    assert {path.name for path in WORKFLOWS} == {"ci.yml", "release-please.yml"}


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda path: path.name)
def test_every_action_is_pinned_to_a_commit_sha_with_its_version(workflow: Path) -> None:
    uses = _USES_RE.findall(workflow.read_text(encoding="utf-8"))
    assert uses, workflow.name
    for action, rest in uses:
        assert _PINNED_RE.fullmatch(action), f"{workflow.name}: {action} is not pinned to a full commit SHA"
        assert _VERSION_COMMENT_RE.fullmatch(rest), f"{workflow.name}: {action} has no `# vX.Y.Z` comment"


def test_dependabot_moves_the_action_pins_weekly() -> None:
    text = (REPO_ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    assert re.search(r"package-ecosystem:\s*github-actions", text)
    assert re.search(r"interval:\s*weekly", text)


def test_release_please_is_the_only_publish_path() -> None:
    assert not (REPO_ROOT / ".github" / "workflows" / "publish.yml").exists()
    publishers = [path.name for path in WORKFLOWS if "uv publish" in path.read_text(encoding="utf-8")]
    assert publishers == ["release-please.yml"]
    for path in WORKFLOWS:
        text = path.read_text(encoding="utf-8")
        assert "publish.yml" not in text, path.name
        assert not re.search(r"^\s*release:\s*$", text, re.MULTILINE), f"{path.name} triggers on a release event"


def test_release_please_reads_its_config_and_manifest() -> None:
    text = RELEASE_WORKFLOW.read_text(encoding="utf-8")
    steps = [step for job in _jobs(text).values() for step in _steps(job)]
    actions = [step for step in steps if "googleapis/release-please-action@" in step]
    assert len(actions) == 1, "release-please.yml runs release-please-action exactly once"
    assert not re.search(r"^\s*release-type:", text, re.MULTILINE), (
        "a `release-type` input makes the action ignore release-please-config.json"
    )

    config = json.loads((REPO_ROOT / "release-please-config.json").read_text(encoding="utf-8"))
    package = config["packages"]["."]
    assert package["release-type"] == "python"
    # Pre-1.0: a feat bumps the patch and a breaking change bumps the minor, never 1.0.0.
    assert package["bump-minor-pre-major"] is True
    assert package["bump-patch-for-minor-pre-major"] is True

    manifest = json.loads((REPO_ROOT / ".release-please-manifest.json").read_text(encoding="utf-8"))
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert manifest == {".": pyproject["project"]["version"]}


def test_only_the_publish_job_can_mint_the_oidc_token() -> None:
    # Parsed, not grepped: `write-all`, a quoted 'write', a trailing comment, a flow map and a
    # workflow-level grant that a job without its own `permissions:` inherits all hand out the
    # token. PyPI matches the trusted publisher on the repository and the workflow file, never
    # on the job, so any job that can mint the token can publish.
    oidc_jobs: list[tuple[str, str]] = []
    for workflow in WORKFLOWS:
        doc = yaml.safe_load(workflow.read_text(encoding="utf-8"))
        default = doc.get("permissions")
        for name, job in doc["jobs"].items():
            if _can_mint_oidc(job["permissions"] if "permissions" in job else default):
                oidc_jobs.append((workflow.name, name))
    assert oidc_jobs == [("release-please.yml", "publish")]


def test_the_publish_job_runs_no_build_and_no_repository_code() -> None:
    # `uv build` installs and runs the build backend from PyPI. With no checkout and no build,
    # nothing from the repository and nothing fetched at build time runs where the token exists.
    publish = _jobs(RELEASE_WORKFLOW.read_text(encoding="utf-8"))["publish"]
    assert _actions(publish) == ["actions/download-artifact", "astral-sh/setup-uv"]
    assert _runs(publish) == [_ID_GUARD, "uv publish"]


def test_the_publish_job_uploads_only_what_the_build_job_built() -> None:
    jobs = _jobs(RELEASE_WORKFLOW.read_text(encoding="utf-8"))
    for name in RELEASE_JOBS:
        assert re.search(rf"^    {re.escape(_RELEASE_GATE)}\s*$", jobs[name], re.MULTILINE), (
            f"release-please.yml/{name} runs only when release-please cut a release"
        )
    assert re.search(r"^    needs:\s*release-please\s*$", jobs["build"], re.MULTILINE)
    assert re.search(r"^    needs:\s*\[release-please, build\]\s*$", jobs["verify"], re.MULTILINE)
    assert re.search(r"^    needs:\s*\[release-please, build, verify\]\s*$", jobs["publish"], re.MULTILINE), (
        "publish waits for verify: a distribution that does not import is never published"
    )
    _assert_hands_off_dist_by_id(RELEASE_WORKFLOW, "build", "verify")
    _assert_hands_off_dist_by_id(RELEASE_WORKFLOW, "build", "publish")


def test_the_build_job_runs_nothing_but_the_build() -> None:
    # Whatever runs in `build` sits next to the artifact before it is uploaded. The checks that
    # install the built distributions (and their unpinned dependencies) run in `verify`.
    build = _jobs(RELEASE_WORKFLOW.read_text(encoding="utf-8"))["build"]
    assert _runs(build) == ["uv build"]
    assert _actions(build) == [
        "actions/checkout",
        "actions/setup-python",
        "astral-sh/setup-uv",
        "actions/upload-artifact",
    ]


def test_the_verify_job_imports_each_distribution_with_no_permissions() -> None:
    # The imports install the runtime dependencies from PyPI, unpinned: no token, and a download
    # of its own, so at worst it deletes the artifact and the download by ID in publish fails.
    verify = _workflow(RELEASE_WORKFLOW)["jobs"]["verify"]
    assert verify["permissions"] == {}, "verify holds no token permissions"
    runs = [step["run"] for step in verify["steps"] if "run" in step]
    for dist in ("dist/*.whl", "dist/*.tar.gz"):
        assert any(run.startswith(f"uv run --isolated --no-project --with {dist} python -c ") for run in runs), (
            f"verify imports the server from {dist} in a fresh environment"
        )
    # No checkout, so no .python-version: setup-uv's `python-version` sets UV_PYTHON instead.
    (setup_uv,) = [step for step in verify["steps"] if str(step.get("uses", "")).startswith(_SETUP_UV)]
    python_version = (REPO_ROOT / ".python-version").read_text(encoding="utf-8").strip()
    assert setup_uv["with"]["python-version"] == python_version, "verify imports on the project's Python"


def test_ci_runs_the_release_verify_job_on_every_pr() -> None:
    # Release PRs start no CI, so CI's `verify` is what exercises the release's handoff and
    # checks before a release: it must be the same job, on the smoke test's artifact.
    _assert_hands_off_dist_by_id(CI_WORKFLOW, "smoke-test", "verify")
    release = _workflow(RELEASE_WORKFLOW)["jobs"]["verify"]
    ci = _workflow(CI_WORKFLOW)["jobs"]["verify"]
    on_the_release_artifact = json.loads(json.dumps(ci["steps"]).replace("needs.smoke-test.", "needs.build."))
    assert on_the_release_artifact == release["steps"], "CI's verify runs the release's verify steps"
    assert ci["permissions"] == release["permissions"] == {}
    # The upload too: the same pinned commit in CI and in the release.
    release_uses = set(_USES_RE.findall(RELEASE_WORKFLOW.read_text(encoding="utf-8")))
    for action in ("actions/upload-artifact@", "actions/download-artifact@"):
        ci_uses = {
            use for use in _USES_RE.findall(CI_WORKFLOW.read_text(encoding="utf-8")) if use[0].startswith(action)
        }
        release_pins = {use for use in release_uses if use[0].startswith(action)}
        assert ci_uses == release_pins and len(ci_uses) == 1, f"{action}: CI and the release pin the same commit"


@pytest.mark.parametrize("job", RELEASE_JOBS)
def test_the_release_jobs_never_restore_a_shared_cache(job: str) -> None:
    # What reaches PyPI is built in `build`, checked in `verify` and uploaded from `publish`: a
    # cache another job saved must reach none of them.
    where = f"release-please.yml/{job}"
    block = _jobs(RELEASE_WORKFLOW.read_text(encoding="utf-8"))[job]
    setup_uv = [step for step in _steps(block) if _SETUP_UV in step]
    assert setup_uv, f"{where} sets up uv"
    for step in setup_uv:
        assert _ENABLE_CACHE_FALSE_RE.search(step), f"{where}: setup-uv needs `enable-cache: false`"
    assert "actions/cache" not in _actions(block), f"{where} restores a cache"
    assert not re.search(r"^\s+cache:", block, re.MULTILINE), f"{where}: setup-python's `cache:` restores a cache"


@pytest.mark.parametrize(
    ("workflow", "job"), CHECKSUMMED_UV_JOBS, ids=[f"{path.name}/{job}" for path, job in CHECKSUMMED_UV_JOBS]
)
def test_the_release_uv_is_one_whose_checksum_setup_uv_ships(workflow: Path, job: str) -> None:
    where = f"{workflow.name}/{job}"
    setup_uv = [step for step in _steps(_jobs(workflow.read_text(encoding="utf-8"))[job]) if _SETUP_UV in step]
    assert len(setup_uv) == 1, f"{where} sets up uv exactly once"
    (step,) = setup_uv
    assert re.search(r"^\s+version:\s*latest-known\s*$", step, re.MULTILINE), (
        f"{where}: `latest` checks the archive against a manifest from the same download origin"
    )
    assert re.search(r"^\s+require-checksums:\s*true\s*$", step, re.MULTILINE), (
        f"{where}: setup-uv needs `require-checksums: true`"
    )
    assert not re.search(r"^\s+checksum:", step, re.MULTILINE), (
        f"{where}: a `checksum:` input replaces the SHA-256 that setup-uv ships"
    )


def test_ci_keys_the_uv_cache_on_the_lockfile() -> None:
    jobs = _jobs(CI_WORKFLOW.read_text(encoding="utf-8"))
    setup_uv = [(name, step) for name, job in jobs.items() for step in _steps(job) if _SETUP_UV in step]
    assert setup_uv, "ci.yml sets up uv"
    for name, step in setup_uv:
        if _ENABLE_CACHE_FALSE_RE.search(step):
            continue  # no cache to key (CI's verify mirrors the release, which caches nothing)
        assert re.search(r"^\s+cache-dependency-glob:\s*uv\.lock\s*$", step, re.MULTILINE), (
            f"ci.yml/{name}: the default glob hashes pyproject.toml, which every release rewrites"
        )


def test_the_smoke_test_imports_the_server_without_dev_dependencies() -> None:
    runs = _runs(_jobs(CI_WORKFLOW.read_text(encoding="utf-8"))["smoke-test"])
    assert [run for run in runs if run.startswith("uv sync")] == ["uv sync --frozen --no-dev"]
    # A plain `uv run` syncs the project again with the default groups, dev included. The checks
    # that install a built distribution use no project environment at all (`--no-project`).
    project_runs = [run for run in runs if run.startswith("uv run") and "--no-project" not in run]
    assert project_runs, "the smoke test runs the import check"
    assert all(run.startswith("uv run --no-sync ") for run in project_runs), project_runs


def test_release_please_ignores_pull_request_overrides() -> None:
    config = json.loads((REPO_ROOT / "release-please-config.json").read_text(encoding="utf-8"))
    assert config["ignore-pull-request-overrides"] is True


def test_dependabot_moves_the_pins_in_one_pr_after_a_cooldown() -> None:
    text = (REPO_ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    assert re.search(r"^\s+cooldown:\s*\n\s+default-days:\s*7\s*$", text, re.MULTILINE)
    assert re.search(r"^\s+groups:\s*\n\s+github-actions:\s*\n\s+patterns:\s*\n\s+- \"\*\"\s*$", text, re.MULTILINE)
