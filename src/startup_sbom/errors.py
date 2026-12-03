"""Exception hierarchy for startup-sbom."""

from __future__ import annotations


class StartupSBOMError(Exception):
    """Base class for all errors raised by startup-sbom."""


class TargetError(StartupSBOMError):
    """The scan target could not be opened, validated or acquired."""


class InputError(TargetError):
    """A user-supplied input document (SBOM to enrich, report, policy, exceptions) is invalid."""


class RootFSError(StartupSBOMError):
    """An operation on the analysed root filesystem failed or was refused."""


class PathNotFoundError(RootFSError, FileNotFoundError):
    """A path does not exist inside the analysed root filesystem."""


class SymlinkLoopError(RootFSError):
    """Symlink resolution exceeded the hop budget."""


class NotADirError(RootFSError, NotADirectoryError):
    """A path component that must be a directory is not one."""


class ReadLimitError(RootFSError):
    """A file exceeded the configured read limit."""


class ParseError(StartupSBOMError):
    """A package database or configuration file could not be parsed."""


class NetworkError(StartupSBOMError):
    """A remote data source could not be reached or returned bad data."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status  # the HTTP status, when the server did answer


class BundleError(TargetError):
    """An offline intel bundle is malformed or fails verification (exit code 2)."""


class OutputError(StartupSBOMError):
    """A report could not be written."""


class ScanCancelledError(StartupSBOMError):
    """The scan was cancelled through its cancel event."""


class PolicyError(InputError):
    """The policy file is unreadable or invalid (a usage error)."""


class ExceptionsError(InputError):
    """The exceptions file is unreadable or invalid (fails the run like a policy breach)."""
