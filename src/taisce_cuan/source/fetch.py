"""
Copyright (C) 2026 Lightwell

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

         http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
"""

from __future__ import annotations

import hashlib
import logging
import re
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

import httpx

from taisce_cuan.sdist import SDIST_EXTENSIONS, canonicalize_name, compute_sha256

logger = logging.getLogger(__name__)


def _extension_rank(filename: str) -> int:
    """Return the preference rank of a filename's sdist extension.

    Lower is more preferred; a filename without a recognized sdist extension
    ranks last so it is never chosen over a real sdist.
    """
    lowered = filename.lower()
    for rank, ext in enumerate(SDIST_EXTENSIONS):
        if lowered.endswith(ext):
            return rank
    return len(SDIST_EXTENSIONS)


def _sdist_extension(filename: str | None) -> str:
    """Return the sdist archive extension for a filename, defaulting to .tar.gz."""
    if filename:
        lowered = filename.lower()
        for ext in SDIST_EXTENSIONS:
            if lowered.endswith(ext):
                return ext
    return ".tar.gz"


def _select_best_sdist(
    entries: Iterable[dict], include: Callable[[dict], bool]
) -> dict | None:
    """Return the included entry whose "filename" has the most-preferred extension.

    Entries rejected by ``include`` or without a recognized sdist extension are
    never selected. Returns None when no entry qualifies.
    """
    best_entry: dict | None = None
    best_rank = len(SDIST_EXTENSIONS)
    for entry in entries:
        if not include(entry):
            continue
        rank = _extension_rank(entry.get("filename", ""))
        if rank < best_rank:
            best_entry = entry
            best_rank = rank
    return best_entry


RHTL_SIMPLE_DEFAULT = (
    "https://packages.redhat.com/api/pypi/public-trusted-libraries/main/simple"
)
PYPI_API_DEFAULT = "https://pypi.org/pypi"
SUPPORTED_REGISTRIES = {
    "rhtl",
    "packages.redhat.com",
    "pypi",
    "pypi.org",
    "pypi.python.org",
}
MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024


def check_https(url: str) -> None:
    if urlparse(url).scheme.lower() != "https":
        raise ValueError(f"TLS is required for source and provenance URLs: {url}")


@dataclass(frozen=True)
class SdistSourceInfo:
    registry: str
    download_url: str
    sha256: str
    size: int
    upload_time: str | None
    provenance_url: str | None = None
    filename: str | None = None


class SdistSourceFetcher:
    """Resolve, download, and preserve raw source distributions and origin evidence."""

    def __init__(
        self,
        rhtl_simple_url: str = RHTL_SIMPLE_DEFAULT,
        pypi_api_url: str = PYPI_API_DEFAULT,
        client: httpx.Client | None = None,
        max_download_bytes: int = MAX_DOWNLOAD_BYTES,
    ):
        check_https(rhtl_simple_url)
        check_https(pypi_api_url)
        self.rhtl_simple_url = rhtl_simple_url.rstrip("/")
        self.pypi_api_url = pypi_api_url.rstrip("/")
        self._client = client or httpx.Client(timeout=30.0, follow_redirects=True)
        self.max_download_bytes = max_download_bytes
        self._reset_state()

    def _reset_state(self) -> None:
        self.last_rhtl_index: bytes | None = None
        self.last_rhtl_url: str | None = None
        self.last_rhtl_status: int | None = None
        self.last_rhtl_reason: str | None = None
        self.last_advertised_provenance: bytes | None = None
        self.last_advertised_provenance_sha256: str | None = None
        self.last_advertised_provenance_status: int | None = None
        self.last_advertised_provenance_remote_url: str | None = None

    def query_rhtl(self, package: str, version: str) -> SdistSourceInfo | None:
        canonical = canonicalize_name(package)
        url = f"{self.rhtl_simple_url}/{canonical}/"
        self.last_rhtl_url = url
        try:
            response = self._client.get(
                url, headers={"Accept": "application/vnd.pypi.simple.v1+json"}
            )
            self.last_rhtl_status = response.status_code
            self.last_rhtl_index = response.content
            if response.status_code != 200:
                self.last_rhtl_reason = "unavailable"
                return None
            data = response.json()
            # Escape each hyphen-delimited segment separately so that re.escape()
            # doesn't turn hyphens into \-, which breaks the [-_.] character class
            # when substituted.
            name_pat = r"[-_.]".join(re.escape(p) for p in canonical.split("-"))
            ext_pat = "|".join(re.escape(ext) for ext in SDIST_EXTENSIONS)
            pattern = re.compile(
                rf"^{name_pat}-{re.escape(version)}(?:{ext_pat})$", re.I
            )
            best_entry = _select_best_sdist(
                data.get("files", []),
                lambda entry: bool(pattern.match(entry.get("filename", ""))),
            )
            if best_entry is not None:
                provenance = best_entry.get("provenance")
                if provenance is None:
                    self.last_rhtl_reason = "not-advertised"
                elif not isinstance(provenance, str) or not provenance.strip():
                    raise ValueError(
                        f"Invalid provenance URL in RHTL index: {provenance!r}"
                    )
                else:
                    check_https(provenance)
                return SdistSourceInfo(
                    "rhtl",
                    best_entry["url"],
                    best_entry.get("hashes", {}).get("sha256", ""),
                    best_entry.get("size", 0),
                    best_entry.get("upload-time"),
                    provenance,
                    filename=best_entry.get("filename", ""),
                )
            self.last_rhtl_reason = "not-advertised"
        except ValueError:
            raise
        except Exception as exc:
            self.last_rhtl_reason = "unavailable"
            logger.warning("Error querying RHTL for %s %s: %s", package, version, exc)
        return None

    def query_pypi(self, package: str, version: str) -> SdistSourceInfo | None:
        url = f"{self.pypi_api_url}/{package}/{version}/json"
        try:
            response = self._client.get(url)
            if response.status_code != 200:
                return None
            best_entry = _select_best_sdist(
                response.json().get("urls", []),
                lambda entry: entry.get("packagetype", "sdist") == "sdist",
            )
            if best_entry is not None:
                return SdistSourceInfo(
                    "pypi.org",
                    best_entry["url"],
                    best_entry.get("digests", {}).get("sha256", ""),
                    best_entry.get("size", 0),
                    best_entry.get("upload_time"),
                    filename=best_entry.get("filename", ""),
                )
        except Exception as exc:
            logger.warning("Error querying PyPI for %s %s: %s", package, version, exc)
        return None

    def download_exact(
        self, url: str, destination: Path, expected_sha: str, expected_size: int = 0
    ) -> None:
        check_https(url)
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(
            prefix=f".{destination.name}.", dir=destination.parent
        )
        Path(temporary).unlink(missing_ok=True)
        try:
            with self._client.stream("GET", url) as response:
                response.raise_for_status()
                if urlparse(str(response.url)).scheme.lower() != "https":
                    raise ValueError("source request redirected away from TLS")
                declared = int(response.headers.get("content-length", "0") or 0)
                limit = expected_size or declared or self.max_download_bytes
                if limit > self.max_download_bytes:
                    raise ValueError("download exceeds configured size bound")
                size = 0
                with open(temporary, "wb") as out:
                    for chunk in response.iter_bytes():
                        size += len(chunk)
                        if size > self.max_download_bytes or (
                            expected_size and size > expected_size
                        ):
                            raise ValueError("download exceeded advertised size")
                        out.write(chunk)
                if expected_size and size != expected_size:
                    raise ValueError(
                        f"download size mismatch: expected {expected_size}, got {size}"
                    )
            actual = compute_sha256(Path(temporary))
            if actual.lower() != expected_sha.lower():
                raise ValueError(
                    f"SHA-256 mismatch: expected {expected_sha}, got {actual}"
                )
            Path(temporary).replace(destination)
        finally:
            Path(temporary).unlink(missing_ok=True)

    def fetch(
        self,
        package: str,
        version: str,
        output_dir: Path,
        registries: list[str] | str | None = None,
        rhtl_only: bool = False,
    ) -> tuple[Path, SdistSourceInfo, SdistSourceInfo | None]:
        self._reset_state()

        if isinstance(registries, str):
            req = [x.strip().lower() for x in registries.split(",") if x.strip()]
        elif registries is not None:
            req = [x.strip().lower() for x in registries if x.strip()]
        else:
            req = ["rhtl"] if rhtl_only else ["rhtl", "pypi.org"]
        for reg in req:
            if reg not in SUPPORTED_REGISTRIES:
                raise ValueError(f"Unrecognized registry '{reg}'")

        rhtl = (
            self.query_rhtl(package, version)
            if any(x in ("rhtl", "packages.redhat.com") for x in req)
            else None
        )
        pypi = (
            self.query_pypi(package, version)
            if any(x in ("pypi", "pypi.org", "pypi.python.org") for x in req)
            else None
        )
        selected = rhtl or pypi
        if selected is None:
            raise RuntimeError(
                f"Package {package} {version} could not be resolved from {req}"
            )
        if not selected.sha256:
            raise ValueError(
                f"No SHA-256 digest provided by registry '{selected.registry}'"
            )

        root = output_dir
        root.mkdir(parents=True, exist_ok=True)
        downloads = root / "downloads"
        downloads.mkdir(parents=True, exist_ok=True)
        extension = _sdist_extension(selected.filename)
        dest = downloads / f"{canonicalize_name(package)}-{version}{extension}"
        self.download_exact(selected.download_url, dest, selected.sha256, selected.size)

        if self.last_rhtl_index is not None:
            (root / "rhtl-index.pep691.json").write_bytes(self.last_rhtl_index)

        raw_advertised: bytes | None = None
        if selected.provenance_url is not None:
            check_https(selected.provenance_url)
            response = self._client.get(selected.provenance_url)
            self.last_advertised_provenance_status = response.status_code
            self.last_advertised_provenance_remote_url = str(response.url)
            response.raise_for_status()
            if urlparse(str(response.url)).scheme.lower() != "https":
                raise ValueError("provenance request redirected away from TLS")
            body = response.content
            if len(body) > self.max_download_bytes:
                raise ValueError("provenance exceeds configured size bound")
            raw_advertised = body
            self.last_advertised_provenance = body
            self.last_advertised_provenance_sha256 = hashlib.sha256(body).hexdigest()
            (root / "provenance.pep740.json").write_bytes(body)
        elif selected.registry in {"rhtl", "packages.redhat.com"}:
            (root / "provenance.pep740.json").unlink(missing_ok=True)

        from taisce_cuan.provenance import capture_source_origin

        capture_source_origin(
            root=root,
            package=package,
            version=version,
            sdist_path=dest,
            registry=selected.registry,
            download_url=selected.download_url,
            sha256=selected.sha256,
            size=selected.size,
            provenance_url=selected.provenance_url,
            raw_rhtl_index=self.last_rhtl_index,
            raw_advertised_provenance=raw_advertised,
            last_rhtl_url=self.last_rhtl_url,
            last_rhtl_status=self.last_rhtl_status,
            last_rhtl_reason=self.last_rhtl_reason,
            last_advertised_provenance_status=self.last_advertised_provenance_status,
            last_advertised_provenance_remote_url=self.last_advertised_provenance_remote_url,
        )

        return dest, selected, pypi
