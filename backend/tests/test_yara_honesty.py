"""YARA reads text INSIDE files or memory, never file names. A rule made only of bare file names must say so."""
from app.generate import yara_draft as yd


def spec(*texts, hashes=()):
    return {"strings": [{"text": t, "origin": "report"} for t in texts], "hashes": list(hashes), "match": "any", "sentence": ""}


def test_bare_file_names_are_recognised_and_paths_are_not():
    assert yd.is_bare_file_name("archive.7z") and yd.is_bare_file_name("Updater-service.exe")
    assert not yd.is_bare_file_name("C:\\Users\\Public\\x.exe")  # a path can appear inside a script or in memory
    assert not yd.is_bare_file_name("-enc JAB")
    assert not yd.is_bare_file_name("Global\\mutex")
    assert not yd.is_bare_file_name("mutex")


def test_name_only_needs_every_string_to_be_a_bare_name_and_no_hash():
    assert yd.name_only(spec("archive.7z", "Updater.exe"))
    assert not yd.name_only(spec("archive.7z", "C:\\Users\\Public\\x.exe"))
    assert not yd.name_only(spec("archive.7z", hashes=[{"kind": "sha256", "value": "a" * 64, "ref": "i1"}]))
    assert not yd.name_only(spec())


def test_the_explanation_does_not_claim_the_rule_finds_files_by_name():
    text = yd.explain(spec("archive.7z"), [], True)
    assert "not files that carry this name" in text and "file-creation rule" in text
    other = yd.explain(spec("C:\\Users\\Public\\x.exe"), [], True)
    assert "file names" not in other


def test_the_prompt_tells_the_ai_what_yara_matches():
    assert "never \"files named" in yd.SYSTEM and "INSIDE files or memory" in yd.SYSTEM
