from pathlib import Path
import yaml

import portdrift


def test_version_is_1_3_0() -> None:
    assert portdrift.__version__ == "1.3.0"


def test_systemd_units_and_logrotate_configs_are_valid() -> None:
    root = Path(__file__).resolve().parent.parent
    service_text = (root / "deploy/systemd/portdrift.service").read_text(encoding="utf-8")
    timer_text = (root / "deploy/systemd/portdrift.timer").read_text(encoding="utf-8")
    logrotate_text = (root / "deploy/logrotate/portdrift").read_text(encoding="utf-8")

    assert "SuccessExitStatus=0 1" in service_text
    assert "--jsonl" in service_text
    assert "OnUnitActiveSec=15min" in timer_text
    assert "copytruncate" in logrotate_text


def test_release_workflow_yaml_parses_cleanly() -> None:
    root = Path(__file__).resolve().parent.parent
    workflow = yaml.safe_load((root / ".github/workflows/release.yml").read_text(encoding="utf-8"))
    assert "build-linux-amd64" in workflow["jobs"]
