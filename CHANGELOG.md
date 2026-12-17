# Changelog

## Release 1.3.0 (2026-12-17)

### Changes

- Dropped support for Python 3.10. Python 3.11 or later is now required.
- Raised minimum dependency versions: `websockets>=14.4`, `cbor2>=6.3.0`,
  `zstandard>=0.26.0` and `valkey>=6.2.0`.
- Updated all locked dependencies, fixing the known vulnerabilities reported
  against the previous lock file.
- Bumped the `pip-audit` pre-commit hook to v2.10.1.


## Release 1.2.0 (2026-04-29)

### New

- `BlueSkySight-Firehose` can now include the full post text in the sighting
  sent to Vulnerability-Lookup. Set `include_post_content = True` in the
  configuration file to enable it (defaults to `False`).

### Improvements

- Widened the `pyvulnerabilitylookup` dependency constraint to `>=2.0.0,<5.0.0`.
- Declared support for Python 3.13 and 3.14.


## Release 1.0.0 (2025-02-13)

This release introduces the capability to report errors, warnings,
and heartbeats to a Valkey datastore, facilitating centralized monitoring.
Events are reported using Python coroutines, with the heartbeat integrated
into the main event loop.


## Release 0.5.0 (2025-01-06)

The initial code for connecting to BlueSky's firehose has been replaced with
a better implementation. However, the original code is still available and can
be executed using the command `BlueSkySight-Firehose-v1`, while the new default
implementation can be executed with `BlueSkySight-Firehose`.

The command to connect to BlueSky's firehose via Jetstream remains unchanged.


## Release 0.4.0 (2025-01-06)

### New

- Added a function (and new command) to connect to Bluesky's firehose via Jetstream.
  ([c800d31](https://github.com/CIRCL/BlueSkySight/commit/c800d31))

### Improvements

- Automatically reconnects when the server closes the connection.
  ([1ec09a6](https://github.com/CIRCL/BlueSkySight/commit/1ec09a6))
- Improved function to parse Bluesky's firehose.
  ([c03a461](https://github.com/CIRCL/BlueSkySight/commit/c03a461))
- The list of regular expressions is now in the configuration file.
  ([612c1ec](https://github.com/CIRCL/BlueSkySight/commit/612c1ec))


## Release 0.3.0 (2024-12-25)

- If the resolution of the DID to a handle fails, simply return the AT URI (with the DID).


## Release 0.2.0 (2024-12-19)

- Various small improvements.

## Release 0.1.0 (2024-12-19)

- First working prototype uploaded to PyPI.
