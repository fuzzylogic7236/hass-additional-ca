# Additional CA (Pinned)

This fork of [Athozs/hass-additional-ca](https://github.com/Athozs/hass-additional-ca) adds verified self-signed CA roots to Home Assistant Core's shared default HTTPS client. Version 1.0.0 introduces a required fingerprint and a new configuration format. It targets Linux and was tested in Home Assistant Core 2026.12.2.

## Scope

Home Assistant's standard aiohttp sessions use a shared TLS context. Each configured root can authenticate **any hostname** in clients using that context, including other integrations. The pin identifies the root certificate. It does not limit trust to one service or pin a rotating leaf.

The component reads the configured files on startup, checks all of them and adds the verified certificates in memory. It does not write or remove CA files, run shell commands, patch Certifi, install packages, make network calls, or change system trust. Applications, browsers, independent Python SSL contexts and clients using other TLS configurations may need separate trust settings.

## Install

1. Back up Home Assistant and the current configuration. Download `additional_ca.zip` and its checksum from [this fork's release](https://github.com/fuzzylogic7236/hass-additional-ca/releases/latest). Verify the ZIP using `sha256sum -c additional_ca.zip.sha256` or PowerShell `Get-FileHash .\additional_ca.zip -Algorithm SHA256`.
2. Extract the archive so the manifest is at `/config/custom_components/additional_ca/manifest.json`. The archive contains the contents of the component directory. Use a clean destination. The original and this fork share the same integration domain and cannot coexist.
3. Create `/config/additional_ca/` and copy a single **public** root per file. Keep keys elsewhere. Obtain the SHA-256 fingerprint from a trusted copy independently of the deployed file. For example, run `openssl x509 -in office-root.crt -noout -fingerprint -sha256` and remove separators from the hex digits.
4. Add the following top-level block to `configuration.yaml`, replacing the example filename and fingerprint with your own. Protect both the YAML and the files from unauthorized writes.

```yaml
additional_ca:
  office:
    file: office-root.crt
    sha256: "REPLACE_WITH_64_HEX_DIGITS"
```

5. Check the configuration and restart Home Assistant Core. Review the logs for `additional_ca`. If the client initialized before the root was loaded, reload that client integration. Keep SSL validation enabled and connect with the name on the server certificate.

### Requirements

Use one to sixteen named entries. Use lowercase letters, numbers, underscores or hyphens in aliases, starting with a letter or number. Files must be ordinary, single-link files in the specified directory. Use a simple filename ending in `.crt` or `.pem` with no subdirectories. Each file must contain exactly one canonical PEM certificate up to 32 KiB. The pin is the SHA-256 digest of the DER certificate. The root must be within its validity period, self-signed, have critical CA basic constraints and allow certificate signing in key usage. The component rejects an invalid batch before loading roots.

### Upgrade and rollback

The old shorthand `office: office-root.crt` is unsupported. If upgrading from upstream, stop its updates, back up the old component and install into a fresh directory. Check for leftover system trust or startup hooks from earlier installations. This fork deliberately leaves those files alone. A clean Core container may be necessary to remove previous changes. An upstream Marketplace listing can overwrite files if still managed there. Install only one version and keep updates manual.

To revoke or rotate a root, remove its configuration or update the file and pin, then fully restart Core. A running process retains CAs that were already loaded. Disabling or reloading a client does not remove them. To uninstall, remove the YAML block and this component, then restart Core.

## Maintenance

[Testing and publishing](CONTRIBUTING.md) describes the isolated tests and repeatable build. Review changes from upstream manually. Publishing is manual. Home Assistant can change its client internals between releases, so rerun the HTTPS test before upgrading Core.
