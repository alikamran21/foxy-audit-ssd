"""#624 · a release run's builds are kept one day, not GitHub's default ninety.

The org is on GitHub's free plan: 500 MB of Actions artifact storage. One `release.yml` run uploads about 330 MB (the
desktop builds and `sdk-dist`), so with the default retention a second release inside ninety days filled the quota,
and `dependency-scan` failed on every push until MAIN deleted 983 MB by hand (2026-10-28). The uploads' only readers
are the same run's jobs (`publish-pypi`, `publish-installers-to-vm`, `publish-github-release`), which download them
minutes later; the files customers get live on the GitHub Release and PyPI, which do not count.

So every `actions/upload-artifact` step in `release.yml` carries `retention-days` of at most 1, and no download in it
reads another run's artifacts (that is what makes one day enough). `ci.yml`'s small reports are left alone.

Parsed as YAML, not grepped, so a key inside a comment cannot satisfy it. Hermetic: stdlib + pyyaml.
"""
from __future__ import annotations

import pathlib

import yaml

_RELEASE = pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows" / "release.yml"
#: The longest a release build may be kept, in days: the run's own jobs read it the same hour.
_MAX_DAYS = 1


def _steps(action: str) -> list[tuple[str, dict]]:
    jobs = yaml.safe_load(_RELEASE.read_text(encoding="utf-8"))["jobs"]
    return [(job, step) for job, body in jobs.items() for step in body.get("steps", [])
            if str(step.get("uses", "")).startswith(action + "@")]


def test_release_yml_still_uploads_its_four_builds():
    names = sorted(step.get("with", {}).get("name") for _, step in _steps("actions/upload-artifact"))
    assert names == ["FoxyAudit-Linux", "FoxyAudit-Windows", "FoxyAudit-macOS", "sdk-dist"], names


def test_every_release_upload_is_kept_at_most_one_day():
    loose = [(job, step.get("name") or step["with"].get("name"), step["with"].get("retention-days"))
             for job, step in _steps("actions/upload-artifact")
             if not (isinstance(step.get("with", {}).get("retention-days"), int)
                     and 1 <= step["with"]["retention-days"] <= _MAX_DAYS)]
    assert not loose, f"release.yml uploads kept longer than {_MAX_DAYS} day (or by default, 90): {loose}"


def test_every_release_download_reads_its_own_run():
    other = [(job, step.get("with", {})) for job, step in _steps("actions/download-artifact")
             if "run-id" in step.get("with", {})]
    assert _steps("actions/download-artifact"), "release.yml no longer downloads its builds: re-read this guard"
    assert not other, f"a download reads another run's artifacts, which a one-day retention would expire: {other}"
