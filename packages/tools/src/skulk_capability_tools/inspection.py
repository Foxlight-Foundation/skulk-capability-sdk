"""Inspect public release signatures and bytes without granting host admission."""

import hashlib
import os
import stat
import sys
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from packaging.specifiers import SpecifierSet
from pydantic import JsonValue

from skulk_capability_sdk.contracts import Denied

from .native_publishing import SignedNativeRuntimeRelease
from .publication_records import (
    publication_digest,
    publication_message,
    publication_release,
    publication_runtime,
    read_publication_record,
)
from .releases import RELEASE_METADATA_MAX_BYTES, PublisherTrust


def read_public(path: Path, limit: int) -> bytes:
    """Read bounded public metadata/artifacts without following links or FIFOs."""
    if sys.platform == "win32":
        import ctypes
        import ctypes.wintypes as wt
        import msvcrt

        for cursor in (path, *path.parents):
            try:
                if os.lstat(cursor).st_file_attributes & 0x00000400:
                    raise Denied("public artifact must be a regular file")
            except OSError:
                break
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.restype = wt.HANDLE
        kernel32.CreateFileW.argtypes = (
            wt.LPCWSTR,
            wt.DWORD,
            wt.DWORD,
            ctypes.c_void_p,
            wt.DWORD,
            wt.DWORD,
            wt.HANDLE,
        )
        kernel32.GetFileType.restype = wt.DWORD
        kernel32.GetFileType.argtypes = (wt.HANDLE,)
        kernel32.CloseHandle.restype = wt.BOOL
        kernel32.CloseHandle.argtypes = (wt.HANDLE,)
        handle = kernel32.CreateFileW(
            str(path),
            0x80000000 | 0x00000080,
            0x00000007,
            None,
            3,
            0x00200000,
            None,
        )
        if handle is None or handle == wt.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if kernel32.GetFileType(handle) != 0x0001:
                kernel32.CloseHandle(handle)
                raise Denied("public artifact must be a regular file")
            descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY)
        except Denied:
            raise
        except BaseException:
            kernel32.CloseHandle(handle)
            raise
        with os.fdopen(descriptor, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or (info.st_file_attributes & 0x00000400):
                raise Denied("public artifact must be a regular file")
            raw = source.read(limit + 1)
        if len(raw) > limit:
            raise Denied("public artifact exceeds its byte bound")
        return raw
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise Denied("public artifact must be a regular file")
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise Denied("public artifact exceeds its byte bound")
    return raw


def inspect_release(
    path: Path,
    trust_path: Path,
    *,
    artifacts: Path | None = None,
    declared_host_version: str | None = None,
) -> dict[str, JsonValue]:
    """Verify publisher/expiry/revocation/signature, optionally hashing all bytes.

    The returned host-version result checks only an explicitly supplied version.
    Installation and execution require the host's independent authorization.
    """
    raw = read_public(path, RELEASE_METADATA_MAX_BYTES)
    record = read_publication_record(raw)
    trust = PublisherTrust.model_validate_json(read_public(trust_path, 65536))
    release = publication_release(record)
    runtime = publication_runtime(record)
    now = int(time.time())
    public = trust.publishers.get(release.publisher)
    revoked = {release.manifest.executable_sha256}
    if isinstance(record, SignedNativeRuntimeRelease):
        # Native distribution and host consent retain both the nested release
        # identity and the exact served record identity, independently of its
        # runtime identity. Every supported withdrawal must stop publication.
        revoked.update((record.runtime.release.digest, hashlib.sha256(raw).hexdigest()))
    if runtime is not None:
        revoked.add(runtime.digest)
        revoked.update(wheel.sha256 for wheel in runtime.wheels)
    if (
        public is None
        or now >= trust.expires_at
        or release.publisher in trust.revoked_publishers
        or revoked.intersection(trust.revoked_artifacts)
        or not release.created_at <= now < release.expires_at
    ):
        raise Denied("release trust, expiry or revocation refused")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(
            bytes.fromhex(record.signature), publication_message(record)
        )
    except (InvalidSignature, ValueError):
        raise Denied("release signature refused") from None
    if artifacts is not None:
        bundle = read_public(artifacts / "bundle.pyz", release.artifact_size)
        if (
            len(bundle) != release.artifact_size
            or hashlib.sha256(bundle).hexdigest() != release.manifest.executable_sha256
        ):
            raise Denied("bundle differs from signed bytes")
        if runtime is not None:
            for wheel in runtime.wheels:
                content = read_public(artifacts / wheel.filename, wheel.size)
                if (
                    len(content) != wheel.size
                    or hashlib.sha256(content).hexdigest() != wheel.sha256
                ):
                    raise Denied("runtime wheel differs from signed bytes")
    return {
        "signature_verified": True,
        "artifact_bytes_verified": artifacts is not None,
        "bundle_id": release.manifest.bundle_id,
        "bundle_version": release.manifest.bundle_version,
        "publisher": release.publisher,
        "sequence": release.sequence,
        "release_sha256": publication_digest(record),
        "declared_host_version_compatible": (
            declared_host_version in SpecifierSet(release.manifest.skulk_requires)
            if declared_host_version is not None
            else None
        ),
        "permissions": list(release.permissions),
    }
