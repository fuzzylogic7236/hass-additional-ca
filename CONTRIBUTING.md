# Testing and releasing

The integration delegates cryptography and schema validation to Home Assistant Core. There are no extra package requirements. The test image is pinned by digest for Linux amd64. Its built-in versions of cryptography and probatio are used. Review these dependencies and the client context behavior when changing the tested Core version.

## Test

Run this from the repository root in a POSIX shell with Docker.

```sh
docker run --rm --network none --cap-drop ALL --security-opt=no-new-privileges \
  --read-only --tmpfs /tmp:rw,nosuid,nodev --tmpfs /config:rw,nosuid,nodev \
  --mount type=bind,src="$PWD",dst=/work,readonly \
  --env TEST_HOMEASSISTANT=1 --entrypoint python3 \
  ghcr.io/home-assistant/home-assistant@sha256:43ce996bc9aa97a742da4b48b864875d2c8254cf2ff5836abbcb091ed9e629ac \
  -B /work/test/test_pinned.py
```

The suite generates disposable test keys and certificates locally. It exercises the actual Home Assistant configuration loader, TLS context and HTTP client against a temporary loopback server. No live installation, network access, credentials or production certificates are required.

## Publish manually

Review the source, retain the upstream license, update the manifest version and wait for a passing test on the exact commit. Run `python3 scripts/build_release.py` in the clean checkout, verify the archive and publish the ZIP and checksum from `dist/` under a matching release tag. Review new dependencies and file list changes explicitly. No job has permission to publish or merge.
