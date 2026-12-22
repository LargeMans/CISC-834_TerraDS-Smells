import csv
import importlib.util
import io
import sys
import tarfile
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # worker processes find the functions by module name
    spec.loader.exec_module(module)
    return module


both = load("detect_both")  # loads detect_archive and detect_resource_smells as the module it patches
detect_archive, runner = both.da, both.drs

REPO_A = (
    'resource "aws_ebs_volume" "v" { size = 1 }\n'
    'resource "aws_lb_listener" "l" {\n  protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n'
    'resource "aws_db_instance" "d" {\n  password = "hunter2"\n  url = "http://example.com"\n}\n'
)
REPO_A2 = 'resource "aws_iam_role_policy_attachment" "a" {\n  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}\n'
REPO_B = 'resource "aws_ebs_volume" "v" { encrypted = true }\nresource "aws_db_instance" "d" { storage_encrypted = false }\n'
BROKEN = 'resource "a" "b" {\n  x =\n'


def inner(members):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


@pytest.fixture
def archive(tmp_path):
    members = [
        ("11.tar.gz", inner([("11/main.tf", REPO_A.encode()), ("11/iam.tf", REPO_A2.encode()), ("11/bad.tf", BROKEN.encode())])),
        ("22.tar.gz", inner([("22/main.tf", REPO_B.encode())])),
        ("33.tar.gz", inner([("33/readme.md", b"no terraform")])),
    ]
    path = tmp_path / "TerraDS.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return path


def rule_rows(path):
    with open(path, newline="") as fh:
        return sorted(tuple(row) for row in csv.reader(fh))


def separate_runs(archive, tmp_path):
    shared, tf = tmp_path / "sep" / "full", tmp_path / "sep" / "tf"
    assert detect_archive.main(["--archive", str(archive), "--out", str(shared), "--workers", "1", "--profiles", "adapted"]) == 0
    assert runner.main(["--archive", str(archive), "--out", str(tf), "--workers", "1"]) == 0
    return shared, tf


def test_one_pass_gives_the_outputs_of_the_two_separate_runs(archive, tmp_path):
    shared, tf = separate_runs(archive, tmp_path)
    out, tf_out = tmp_path / "one" / "full", tmp_path / "one" / "tf"
    assert both.main(["--archive", str(archive), "--out", str(out), "--workers", "1", "--profiles", "adapted", "--tf-out", str(tf_out)]) == 0
    for suffix in ("_adapted.csv", "_adapted.instances.csv"):
        assert Path(f"{out}{suffix}").read_bytes() == Path(f"{shared}{suffix}").read_bytes()
    assert rule_rows(f"{tf_out}.repo_rules.csv") == rule_rows(f"{tf}.repo_rules.csv")
    assert any(row[3] not in ("0", "INSECURE") for row in rule_rows(f"{tf_out}.repo_rules.csv"))  # the fixture does produce insecure settings
    assert not list((tmp_path / "one").glob("*.part_*.csv"))  # parts are merged and removed


def test_the_wrapper_leaves_the_detectors_as_it_found_them(archive, tmp_path):
    before = (detect_archive.parse_bytes, runner.parse_bytes, detect_archive.analyse_repo)
    both.main(["--archive", str(archive), "--out", str(tmp_path / "full"), "--workers", "1", "--profiles", "adapted", "--tf-out", str(tmp_path / "tf")])
    assert (detect_archive.parse_bytes, runner.parse_bytes, detect_archive.analyse_repo) == before


def test_a_resumed_run_gives_the_same_table_as_one_run(archive, tmp_path):
    once = tmp_path / "once" / "tf"
    both.main(["--archive", str(archive), "--out", str(tmp_path / "once" / "full"), "--workers", "1", "--profiles", "adapted", "--tf-out", str(once)])
    cut = tmp_path / "cut" / "tf"
    args = ["--archive", str(archive), "--out", str(tmp_path / "cut" / "full"), "--workers", "1", "--profiles", "adapted", "--tf-out", str(cut)]
    both.main([*args, "--max-repos", "1"])
    both.main([*args, "--resume"])
    assert rule_rows(f"{cut}.repo_rules.csv") == rule_rows(f"{once}.repo_rules.csv")


def test_an_existing_table_needs_a_flag(archive, tmp_path):
    args = ["--archive", str(archive), "--out", str(tmp_path / "full"), "--workers", "1", "--profiles", "adapted", "--tf-out", str(tmp_path / "tf")]
    assert both.main(args) == 0
    assert both.main(args) == 2
    assert both.main([*args, "--overwrite"]) == 0
