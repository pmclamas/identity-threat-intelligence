
"""Tests for safe publication of normalized ATT&CK CSV files."""

import csv

import pytest

from identity_threat_intelligence.ingestion import csv_publication


@pytest.fixture
def techniques():
    return [{
        "attack_id": "T1078",
        "name": "Valid Accounts",
        "description": "Test description",
        "tactics": "persistence",
        "url": "https://attack.mitre.org/techniques/T1078/",
        "is_subtechnique": False,
    }]


def test_staging_does_not_replace_existing_csv(
    tmp_path, techniques
):
    output_file = tmp_path / "identity_techniques.csv"
    output_file.write_text("original-content", encoding="utf-8")

    temporary_file = csv_publication.stage_techniques_csv(
        techniques,
        output_file,
    )

    try:
        assert temporary_file.exists()
        assert temporary_file != output_file
        assert temporary_file.parent == output_file.parent
        assert output_file.read_text(
            encoding="utf-8"
        ) == "original-content"
    finally:
        csv_publication.discard_staged_csv(temporary_file)


def test_publication_replaces_csv_with_expected_format(
    tmp_path, techniques
):
    output_file = tmp_path / "identity_techniques.csv"
    output_file.write_text("old-content", encoding="utf-8")

    temporary_file = csv_publication.stage_techniques_csv(
        techniques,
        output_file,
    )

    csv_publication.publish_staged_csv(
        temporary_file,
        output_file,
    )

    assert not temporary_file.exists()

    with output_file.open(
        "r",
        encoding="utf-8",
        newline="",
    ) as file:
        reader = csv.DictReader(file)
        rows = list(reader)

    assert reader.fieldnames == [
        "attack_id",
        "name",
        "description",
        "tactics",
        "url",
        "is_subtechnique",
    ]

    assert len(rows) == 1
    assert rows[0]["attack_id"] == "T1078"
    assert rows[0]["is_subtechnique"] == "False"


def test_discard_preserves_existing_csv(
    tmp_path, techniques
):
    output_file = tmp_path / "identity_techniques.csv"
    output_file.write_text("original-content", encoding="utf-8")

    temporary_file = csv_publication.stage_techniques_csv(
        techniques,
        output_file,
    )

    csv_publication.discard_staged_csv(temporary_file)

    assert not temporary_file.exists()
    assert output_file.read_text(
        encoding="utf-8"
    ) == "original-content"


def test_staging_cleans_up_after_write_failure(
    tmp_path, techniques, monkeypatch
):
    output_file = tmp_path / "identity_techniques.csv"
    output_file.write_text("original-content", encoding="utf-8")

    def failed_save(records, destination):
        destination.write_text(
            "incomplete",
            encoding="utf-8",
        )
        raise OSError("Simulated CSV write failure")

    monkeypatch.setattr(
        csv_publication,
        "save_techniques",
        failed_save,
    )

    with pytest.raises(
        OSError,
        match="Simulated CSV write failure",
    ):
        csv_publication.stage_techniques_csv(
            techniques,
            output_file,
        )

    assert output_file.read_text(
        encoding="utf-8"
    ) == "original-content"

    assert list(tmp_path.glob("*.tmp")) == []