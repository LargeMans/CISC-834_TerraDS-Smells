import csv
import importlib.util
import io
import json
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


runner = load("detect_resource_smells")

REPO_A = (
    'resource "aws_ebs_volume" "v" { size = 1 }\n'
    'resource "aws_s3_bucket" "b" { bucket = "x" }\n'
    'resource "aws_s3_bucket_versioning" "v" { bucket = "x" }\n'
    'resource "aws_lb_listener" "l" {\n  protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n'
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


def run(archive, out, *extra):
    return runner.main(["--archive", str(archive), "--out", str(out), "--workers", "1", *extra])


def rows(path):
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


def test_rows_and_instances(archive, tmp_path):
    out = tmp_path / "res" / "tf"
    assert run(archive, out) == 0
    rules = {(r["REPO_ID"], r["RULE"]): r for r in rows(f"{out}.repo_rules.csv")}
    ebs = rules[("11", "enc_rest.ebs_volume")]
    assert (ebs["RESOURCES"], ebs["ABSENT"], ebs["INSECURE"]) == ("1", "1", "0")
    versioning = rules[("11", "versioning.s3")]
    assert (versioning["COVERED"], versioning["ABSENT"]) == ("1", "0")  # versioning resource in the same directory
    assert rules[("22", "enc_rest.ebs_volume")]["SECURE"] == "1"
    assert rules[("22", "enc_rest.db_instance")]["INSECURE"] == "1"
    assert rules[("11", "transit.tls_version")]["INSECURE"] == "1"
    iam = rules[("11", "iam.admin_policy_arn")]
    assert (iam["RESOURCES"], iam["INSECURE"]) == ("0", "1")
    assert not any(r["REPO_ID"] == "33" for r in rules.values())

    instances = rows(f"{out}.instances.csv")
    assert {(r["REPO_ID"], r["RULE"], r["STATUS"]) for r in instances} >= {
        ("11", "enc_rest.ebs_volume", "absent"), ("22", "enc_rest.db_instance", "insecure"), ("11", "iam.admin_policy_arn", "insecure")}
    assert all(r["FILE_NAME"].startswith("repo-terrads/") for r in instances)
    ebs = [r for r in instances if r["RULE"] == "enc_rest.ebs_volume"]
    assert len(ebs) == 1 and len(ebs[0]["SIG"]) == 12
    assert [r["SIG"] for r in instances if r["RULE"] == "iam.admin_policy_arn"] == [""]
    assert not any(r["STATUS"] in ("secure", "covered") for r in instances)


def test_summary_inventory_and_status(archive, tmp_path):
    out = tmp_path / "tf"
    run(archive, out)
    summary = json.loads(Path(f"{out}.summary.json").read_text())
    assert summary["complete"] and summary["consumed"] == 3
    assert summary["status"]["failed_syntax"] == 1 and summary["status"]["parsed"] == 3
    by_id = {r["id"]: r for r in summary["rules"]}
    assert by_id["enc_rest.ebs_volume"]["resources"] == 2 and by_id["enc_rest.ebs_volume"]["absent"] == 1
    assert by_id["enc_rest.ebs_volume"]["repos_applicable"] == 2 and by_id["enc_rest.ebs_volume"]["repos_with_smell"] == 1
    assert by_id["enc_rest.ebs_volume"]["examples"]["absent"][0][0] == "11"
    inventory = {r["RESOURCE_TYPE"]: r for r in rows(f"{out}.inventory.csv")}
    assert (inventory["aws_ebs_volume"]["BLOCKS"], inventory["aws_ebs_volume"]["REPOS"]) == ("2", "2")


def test_resume_gives_the_same_files_as_one_run(archive, tmp_path):
    whole, part = tmp_path / "whole", tmp_path / "part"
    run(archive, whole)
    assert run(archive, part, "--max-repos", "1", "--wave-repos", "1") == 0
    assert not Path(f"{part}.summary.json").exists()
    assert run(archive, part, "--resume") == 0
    for suffix in (".repo_rules.csv", ".instances.csv", ".inventory.csv"):
        assert Path(f"{part}{suffix}").read_bytes() == Path(f"{whole}{suffix}").read_bytes(), suffix


def test_existing_outputs_need_a_flag_and_summarize_only(archive, tmp_path, capsys):
    out = tmp_path / "tf"
    assert run(archive, out) == 0
    assert run(archive, out) == 2 and "--overwrite" in capsys.readouterr().err
    assert run(archive, out, "--overwrite") == 0
    Path(f"{out}.summary.json").unlink()
    assert runner.main(["--out", str(out), "--summarize-only"]) == 0
    assert Path(f"{out}.summary.json").exists()
    assert run(archive, tmp_path / "none", "--resume") == 2
