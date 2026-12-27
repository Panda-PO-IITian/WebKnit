"""Download official phishing URL datasets for WebKnit into data/raw/.

Acquires candidate datasets strictly from their official UCI Machine Learning
Repository and Mendeley Data endpoints, enforces a configurable total download
budget (default 500 MB), preserves original raw archives/files untouched,
extracts supported archives into source-specific ``extracted/`` directories,
and records SHA-256 checksums and provenance metadata.

Security note:
    Only official dataset repository endpoints (archive.ics.uci.edu and
    data.mendeley.com) are contacted. URLs contained inside downloaded datasets
    are never visited, resolved, or executed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import requests

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RAW_DATA_DIR = PROJECT_ROOT / "data" / "raw"
MANIFESTS_DIR = PROJECT_ROOT / "data" / "manifests"
DOWNLOAD_RECEIPT_PATH = MANIFESTS_DIR / "download_receipt.json"
USER_AGENT = "WebKnit-Dataset-Acquisition/0.1 (Academic Statistical ML Research)"
CHUNK_SIZE = 1024 * 1024  # 1 MiB


@dataclass(frozen=True)
class DatasetSourceSpec:
    """Official source definition for a candidate dataset."""

    dataset_id: str
    display_name: str
    provider: str  # "uci" or "mendeley"
    raw_subdir: str
    official_page_url: str
    doi: str
    version: str
    uci_id: int | None = None
    uci_zip_url: str | None = None
    mendeley_id: str | None = None
    mendeley_version: int | None = None
    licence: str = "CC BY 4.0"
    licence_url: str = "https://creativecommons.org/licenses/by/4.0/"


DATASET_SPECS: dict[str, DatasetSourceSpec] = {
    "uci_967_phiusiil": DatasetSourceSpec(
        dataset_id="uci_967_phiusiil",
        display_name="UCI PhiUSIIL Phishing URL Dataset",
        provider="uci",
        raw_subdir="uci_967_phiusiil",
        official_page_url="https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
        doi="10.1016/j.cose.2023.103545",
        version="2024-05-12",
        uci_id=967,
        uci_zip_url="https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip",
    ),
    "mendeley_legitphish": DatasetSourceSpec(
        dataset_id="mendeley_legitphish",
        display_name="LegitPhish Dataset",
        provider="mendeley",
        raw_subdir="mendeley_legitphish",
        official_page_url="https://data.mendeley.com/datasets/hx4m73v2sf/2",
        doi="10.17632/hx4m73v2sf.2",
        version="2",
        mendeley_id="hx4m73v2sf",
        mendeley_version=2,
    ),
    "mendeley_url_phish_v2": DatasetSourceSpec(
        dataset_id="mendeley_url_phish_v2",
        display_name="URL-Phish V2",
        provider="mendeley",
        raw_subdir="mendeley_url_phish_v2",
        official_page_url="https://data.mendeley.com/datasets/65z9twcx3r/2",
        doi="10.17632/65z9twcx3r.2",
        version="2",
        mendeley_id="65z9twcx3r",
        mendeley_version=2,
    ),
    "mendeley_philegit_100k": DatasetSourceSpec(
        dataset_id="mendeley_philegit_100k",
        display_name="PhiLegit-100K",
        provider="mendeley",
        raw_subdir="mendeley_philegit_100k",
        official_page_url="https://data.mendeley.com/datasets/726pyz4j53/1",
        doi="10.17632/726pyz4j53.1",
        version="1",
        mendeley_id="726pyz4j53",
        mendeley_version=1,
    ),
    "mendeley_phishing_2024": DatasetSourceSpec(
        dataset_id="mendeley_phishing_2024",
        display_name="Mendeley Phishing URL Dataset (2024)",
        provider="mendeley",
        raw_subdir="mendeley_phishing_2024",
        official_page_url="https://data.mendeley.com/datasets/vfszbj9b36/1",
        doi="10.17632/vfszbj9b36.1",
        version="1",
        mendeley_id="vfszbj9b36",
        mendeley_version=1,
    ),
    "mendeley_phishing_2026": DatasetSourceSpec(
        dataset_id="mendeley_phishing_2026",
        display_name="Mendeley Phishing URL Dataset (January 2026)",
        provider="mendeley",
        raw_subdir="mendeley_phishing_2026",
        official_page_url="https://data.mendeley.com/datasets/3jddhy2f6s/1",
        doi="10.17632/3jddhy2f6s.1",
        version="1",
        mendeley_id="3jddhy2f6s",
        mendeley_version=1,
    ),
    "uci_327_historical": DatasetSourceSpec(
        dataset_id="uci_327_historical",
        display_name="UCI Phishing Websites Dataset",
        provider="uci",
        raw_subdir="uci_327_historical",
        official_page_url="https://archive.ics.uci.edu/dataset/327/phishing+websites",
        doi="10.24432/C51W2X",
        version="2012 (UCI page updated 2024-03-05)",
        uci_id=327,
        uci_zip_url="https://archive.ics.uci.edu/static/public/327/phishing+websites.zip",
    ),
}


def compute_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest of a file using streaming reads."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def load_existing_receipt() -> dict[str, Any]:
    """Load previous download receipt if present."""
    if DOWNLOAD_RECEIPT_PATH.exists():
        return json.loads(DOWNLOAD_RECEIPT_PATH.read_text(encoding="utf-8"))
    return {"datasets": {}}


def save_receipt(receipt: dict[str, Any]) -> None:
    """Persist download receipt JSON under data/manifests/."""
    MANIFESTS_DIR.mkdir(parents=True, exist_ok=True)
    receipt["updated_at_utc"] = datetime.now(UTC).isoformat()
    DOWNLOAD_RECEIPT_PATH.write_text(
        json.dumps(receipt, indent=2, sort_keys=False),
        encoding="utf-8",
    )


def fetch_uci_metadata(session: requests.Session, spec: DatasetSourceSpec) -> dict[str, Any]:
    """Query official UCI API for dataset metadata."""
    resp = session.get(
        f"https://archive.ics.uci.edu/api/dataset?id={spec.uci_id}",
        timeout=30,
    )
    resp.raise_for_status()
    payload = resp.json().get("data", {})
    filename = Path(spec.uci_zip_url or f"uci_{spec.uci_id}.zip").name
    return {
        "official_name": payload.get("name", spec.display_name),
        "doi": payload.get("dataset_doi") or spec.doi,
        "contributors": payload.get("creators") or [],
        "licence": spec.licence,
        "licence_source": spec.official_page_url,
        "publication_date": str(payload.get("year_of_dataset_creation") or ""),
        "last_updated": payload.get("last_updated") or "",
        "published_record_count": payload.get("num_instances"),
        "published_feature_count": payload.get("num_features"),
        "description": payload.get("abstract") or "",
        "files": [
            {
                "filename": filename,
                "download_url": spec.uci_zip_url,
                "expected_size_bytes": None,
            }
        ],
    }


def fetch_mendeley_metadata(session: requests.Session, spec: DatasetSourceSpec) -> dict[str, Any]:
    """Query official Mendeley Data public API for metadata and file list."""
    meta_resp = session.get(
        f"https://data.mendeley.com/public-api/datasets/{spec.mendeley_id}"
        f"?version={spec.mendeley_version}",
        timeout=30,
    )
    meta_resp.raise_for_status()
    meta = meta_resp.json()

    files_resp = session.get(
        f"https://data.mendeley.com/public-api/datasets/{spec.mendeley_id}/files"
        f"?folder_id=root&version={spec.mendeley_version}",
        timeout=30,
    )
    files_resp.raise_for_status()
    raw_files = files_resp.json()
    if not isinstance(raw_files, list):
        raise RuntimeError(f"Unexpected Mendeley files payload for {spec.dataset_id}: {raw_files}")

    contributors = [
        f"{c.get('first_name', '').strip()} {c.get('last_name', '').strip()}".strip()
        for c in meta.get("contributors", [])
    ]
    licence_obj = meta.get("data_licence") or {}
    files = []
    for item in raw_files:
        content = item.get("content_details") or {}
        files.append(
            {
                "filename": item["filename"],
                "file_id": item.get("id"),
                "download_url": content["download_url"],
                "expected_size_bytes": content.get("size"),
                "remote_sha256": content.get("sha256"),
            }
        )

    return {
        "official_name": meta.get("name", spec.display_name),
        "doi": (meta.get("doi") or {}).get("id") or spec.doi,
        "contributors": contributors,
        "licence": licence_obj.get("short_name") or spec.licence,
        "licence_source": licence_obj.get("url") or spec.official_page_url,
        "publication_date": meta.get("publish_date") or "",
        "last_updated": meta.get("modified_on") or "",
        "description": meta.get("description") or "",
        "files": files,
    }


def download_file_stream(
    session: requests.Session,
    url: str,
    dest_path: Path,
    remaining_budget_bytes: int,
) -> int:
    """Download a file atomically via temporary file while enforcing byte budget."""
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest_path.with_suffix(dest_path.suffix + ".part")
    bytes_written = 0

    try:
        with session.get(url, stream=True, timeout=(30, 180)) as resp:
            resp.raise_for_status()
            content_len = resp.headers.get("Content-Length")
            if content_len and content_len.isdigit() and int(content_len) > remaining_budget_bytes:
                raise RuntimeError(
                    f"File size ({int(content_len)} bytes) exceeds remaining budget "
                    f"({remaining_budget_bytes} bytes)."
                )

            with tmp_path.open("wb") as fh:
                for chunk in resp.iter_content(chunk_size=CHUNK_SIZE):
                    if not chunk:
                        continue
                    bytes_written += len(chunk)
                    if bytes_written > remaining_budget_bytes:
                        raise RuntimeError(
                            f"Download aborted: exceeded remaining budget ({remaining_budget_bytes} bytes)."
                        )
                    fh.write(chunk)

        tmp_path.replace(dest_path)
        return bytes_written
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def extract_archive(archive_path: Path, extract_dir: Path) -> dict[str, Any]:
    """Extract .zip or .rar archive into a separate directory without modifying the archive."""
    suffix = archive_path.suffix.lower()
    extract_dir.mkdir(parents=True, exist_ok=True)

    if suffix == ".zip":
        with zipfile.ZipFile(archive_path, "r") as zf:
            # Guard against Zip Slip path traversal
            resolved_root = extract_dir.resolve()
            for member in zf.infolist():
                target = (extract_dir / member.filename).resolve()
                if not str(target).startswith(str(resolved_root)):
                    raise RuntimeError(f"Unsafe zip member path detected: {member.filename}")
            zf.extractall(extract_dir)
        extracted_files = sorted(
            str(p.relative_to(PROJECT_ROOT).as_posix())
            for p in extract_dir.rglob("*")
            if p.is_file()
        )
        return {
            "status": "extracted",
            "tool": "python_zipfile",
            "extracted_dir": str(extract_dir.relative_to(PROJECT_ROOT).as_posix()),
            "extracted_files": extracted_files,
        }

    if suffix == ".rar":
        errors: list[str] = []
        # Try Windows built-in bsdtar (libarchive) first, then 7z if available.
        tar_bin = shutil.which("tar")
        if tar_bin:
            proc = subprocess.run(
                [tar_bin, "-xf", str(archive_path), "-C", str(extract_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                extracted_files = sorted(
                    str(p.relative_to(PROJECT_ROOT).as_posix())
                    for p in extract_dir.rglob("*")
                    if p.is_file()
                )
                return {
                    "status": "extracted",
                    "tool": "tar_libarchive",
                    "extracted_dir": str(extract_dir.relative_to(PROJECT_ROOT).as_posix()),
                    "extracted_files": extracted_files,
                }
            errors.append(f"tar exit {proc.returncode}: {proc.stderr.strip()}")

        seven_z_candidates = [
            shutil.which("7z"),
            r"C:\Program Files\7-Zip\7z.exe",
            r"C:\Program Files (x86)\AOMEI Partition Assistant\7z.exe",
        ]
        for candidate in seven_z_candidates:
            if candidate and Path(candidate).exists():
                proc = subprocess.run(
                    [candidate, "x", "-y", f"-o{extract_dir}", str(archive_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc.returncode == 0:
                    extracted_files = sorted(
                        str(p.relative_to(PROJECT_ROOT).as_posix())
                        for p in extract_dir.rglob("*")
                        if p.is_file()
                    )
                    return {
                        "status": "extracted",
                        "tool": f"7z ({Path(candidate).name})",
                        "extracted_dir": str(extract_dir.relative_to(PROJECT_ROOT).as_posix()),
                        "extracted_files": extracted_files,
                    }
                errors.append(f"7z ({candidate}) exit {proc.returncode}: {proc.stderr.strip()}")

        return {
            "status": "extraction_failed",
            "tool": None,
            "extracted_dir": str(extract_dir.relative_to(PROJECT_ROOT).as_posix()),
            "extracted_files": [],
            "error": "; ".join(errors) or "No RAR-capable extraction tool found.",
        }

    return {"status": "not_an_archive", "extracted_files": []}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Download official WebKnit candidate datasets into data/raw/."
    )
    parser.add_argument(
        "--datasets",
        nargs="+",
        choices=list(DATASET_SPECS.keys()),
        default=list(DATASET_SPECS.keys()),
        help="Subset of dataset IDs to acquire (defaults to all 7 official sources).",
    )
    parser.add_argument(
        "--max-budget-mb",
        type=float,
        default=500.0,
        help="Maximum total download budget in MiB across newly downloaded files (default: 500).",
    )
    parser.add_argument(
        "--refresh",
        action="store_true",
        help="Re-download files even if verified local raw files already exist (overwrites raw files).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Query official APIs and print planned downloads without writing dataset files.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    budget_bytes = int(args.max_budget_mb * 1024 * 1024)
    downloaded_bytes_total = 0

    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    receipt = load_existing_receipt()
    datasets_receipt: dict[str, Any] = receipt.setdefault("datasets", {})

    failures = 0
    for dataset_id in args.datasets:
        spec = DATASET_SPECS[dataset_id]
        target_dir = RAW_DATA_DIR / spec.raw_subdir
        print(
            f"\n[{dataset_id}] Querying official {spec.provider.upper()} source: {spec.official_page_url}"
        )

        try:
            if spec.provider == "uci":
                meta = fetch_uci_metadata(session, spec)
            else:
                meta = fetch_mendeley_metadata(session, spec)
        except Exception as exc:
            failures += 1
            print(f"  ERROR: Failed to fetch official metadata: {exc}")
            datasets_receipt[dataset_id] = {
                "dataset_id": dataset_id,
                "status": "metadata_failed",
                "official_page_url": spec.official_page_url,
                "error": str(exc),
                "checked_at_utc": datetime.now(UTC).isoformat(),
            }
            continue

        file_records: list[dict[str, Any]] = []
        prior_files = {
            f.get("filename"): f
            for f in (datasets_receipt.get(dataset_id, {}).get("files") or [])
            if isinstance(f, dict)
        }

        for fmeta in meta["files"]:
            filename = fmeta["filename"]
            dest_path = target_dir / filename
            expected_size = fmeta.get("expected_size_bytes")

            if args.dry_run:
                size_mb = (
                    f"{expected_size / (1024 * 1024):.2f} MiB" if expected_size else "unknown size"
                )
                print(f"  [DRY-RUN] Would download {filename} ({size_mb}) -> {dest_path}")
                continue

            should_skip = False
            if dest_path.exists() and not args.refresh:
                local_size = dest_path.stat().st_size
                prior = prior_files.get(filename)
                if expected_size is None or local_size == expected_size:
                    local_sha = compute_sha256(dest_path)
                    if prior and prior.get("sha256") and prior["sha256"] != local_sha:
                        print(
                            f"  WARNING: Local checksum mismatch for {filename}; skipping overwrite without --refresh."
                        )
                    else:
                        print(
                            f"  SKIP (verified existing): {filename} ({local_size:,} bytes, sha256={local_sha[:12]}...)"
                        )
                        should_skip = True
                        record = {
                            "filename": filename,
                            "relative_path": str(dest_path.relative_to(PROJECT_ROOT).as_posix()),
                            "download_url": fmeta["download_url"],
                            "size_bytes": local_size,
                            "sha256": local_sha,
                            "downloaded_at_utc": (prior or {}).get(
                                "downloaded_at_utc", datetime.now(UTC).isoformat()
                            ),
                            "status": "existing_verified",
                        }

            if not should_skip:
                remaining = budget_bytes - downloaded_bytes_total
                print(f"  Downloading {filename} ...")
                try:
                    nbytes = download_file_stream(
                        session, fmeta["download_url"], dest_path, remaining
                    )
                    downloaded_bytes_total += nbytes
                    sha = compute_sha256(dest_path)
                    print(
                        f"  SAVED: {filename} ({nbytes / (1024 * 1024):.2f} MiB, sha256={sha[:12]}...)"
                    )
                    record = {
                        "filename": filename,
                        "relative_path": str(dest_path.relative_to(PROJECT_ROOT).as_posix()),
                        "download_url": fmeta["download_url"],
                        "size_bytes": nbytes,
                        "sha256": sha,
                        "downloaded_at_utc": datetime.now(UTC).isoformat(),
                        "status": "downloaded",
                    }
                except Exception as exc:
                    failures += 1
                    print(f"  ERROR downloading {filename}: {exc}")
                    file_records.append(
                        {
                            "filename": filename,
                            "download_url": fmeta["download_url"],
                            "status": "download_failed",
                            "error": str(exc),
                        }
                    )
                    continue

            if dest_path.suffix.lower() in {".zip", ".rar"}:
                extract_dir = target_dir / "extracted"
                if extract_dir.exists() and any(extract_dir.rglob("*")) and not args.refresh:
                    extracted_files = sorted(
                        str(p.relative_to(PROJECT_ROOT).as_posix())
                        for p in extract_dir.rglob("*")
                        if p.is_file()
                    )
                    extraction_info = {
                        "status": "existing_extracted",
                        "extracted_dir": str(extract_dir.relative_to(PROJECT_ROOT).as_posix()),
                        "extracted_files": extracted_files,
                    }
                else:
                    print(
                        f"  Extracting archive {filename} -> {extract_dir.relative_to(PROJECT_ROOT)} ..."
                    )
                    extraction_info = extract_archive(dest_path, extract_dir)
                    print(
                        f"  Extraction status: {extraction_info['status']} ({len(extraction_info.get('extracted_files', []))} files)"
                    )
                # Record checksums of extracted files as well
                extracted_hashes = {}
                for rel_f in extraction_info.get("extracted_files", []):
                    p = PROJECT_ROOT / rel_f
                    if p.is_file():
                        extracted_hashes[rel_f] = {
                            "size_bytes": p.stat().st_size,
                            "sha256": compute_sha256(p),
                        }
                extraction_info["extracted_file_details"] = extracted_hashes
                record["extraction"] = extraction_info

            file_records.append(record)

        if not args.dry_run:
            datasets_receipt[dataset_id] = {
                "dataset_id": dataset_id,
                "display_name": spec.display_name,
                "official_name": meta["official_name"],
                "provider": spec.provider,
                "official_page_url": spec.official_page_url,
                "doi": meta["doi"],
                "version": spec.version,
                "contributors": meta["contributors"],
                "licence": meta["licence"],
                "licence_source": meta["licence_source"],
                "publication_date": meta["publication_date"],
                "last_updated": meta["last_updated"],
                "published_record_count": meta.get("published_record_count"),
                "description": meta["description"],
                "raw_dir": str(target_dir.relative_to(PROJECT_ROOT).as_posix()),
                "files": file_records,
                "status": "ok"
                if all(f.get("status") != "download_failed" for f in file_records)
                else "partial_failure",
            }
            save_receipt(receipt)

    if not args.dry_run:
        print(
            f"\nAcquisition finished. Newly downloaded: {downloaded_bytes_total / (1024 * 1024):.2f} MiB "
            f"(budget: {args.max_budget_mb:.1f} MiB). Receipt: {DOWNLOAD_RECEIPT_PATH.relative_to(PROJECT_ROOT)}"
        )
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
