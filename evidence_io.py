"""Bounded input handling for local evidence files."""


MAX_EVIDENCE_BYTES = 256 * 1024


def read_evidence_text(path, label):
    try:
        with open(path, "rb") as stream:
            raw = stream.read(MAX_EVIDENCE_BYTES + 1)
    except OSError as error:
        raise ValueError(f"{label} could not be read") from error
    if len(raw) > MAX_EVIDENCE_BYTES:
        raise ValueError(f"{label} exceeds the {MAX_EVIDENCE_BYTES}-byte limit")
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise ValueError(
            f"{label} is not valid UTF-8 at byte offset {error.start}"
        ) from error
