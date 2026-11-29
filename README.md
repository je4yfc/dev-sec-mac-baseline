# DevSec macOS Baseline

This Compliance Profile ensures that all hardening projects keep the same quality across macOS operating systems.

The profile assesses CIS Apple macOS 27 Golden Gate Benchmark v1.0.0 and CIS Apple macOS 26 Tahoe Benchmark v2.0.0. Golden Gate is the primary target. Manually classified recommendations are automated where a reliable assessment is available.

macOS 26 and newer pass the release gate; the implemented benchmarks cover macOS 26 and 27. The supported file-level `only_if` guard enforces macOS >= 26 without an upper bound. The profile assesses configuration; it does not apply hardening. The corresponding Ansible role must implement the state described by these controls.

- https://github.com/dev-sec/ansible-collection-hardening

## Standalone Usage

This Compliance Profile requires [InSpec](https://github.com/chef/inspec) for execution:

```sh
sudo inspec exec mac-baseline
```

You can also execute the profile directly from GitHub:

```sh
sudo inspec exec https://github.com/je4yfc/dev-sec-mac-baseline
```

## Policy Inputs

Inputs allow tailoring the compliance profile to your environment. Define inputs in `inspec.yml` or an input file passed via `--input-file`:

```yaml
time_server: time.apple.com
password_min_length: 15
password_max_failed_attempts: 5
allow_major_version_deferral: true
universal_control_disabled: true
safari_history_age_days: 365
time_machine_max_backup_age_hours: 24
```

Execute with custom inputs:

```sh
sudo inspec exec mac-baseline --input-file inputs.yml
```

## Control Categories

Controls are organized into category-based spec files under `controls/`:

- `update_spec.rb`: Apple software update checks, auto-download, auto-install, security responses, deferral.
- `apple_spec.rb`: Apple Account, iCloud sync, Siri, and Apple Intelligence features.
- `network_spec.rb`: Application Firewall, stealth mode, AirDrop, AirPlay, network time (`timed`), Bonjour, HTTP, NFS.
- `sharing_spec.rb`: Sharing services (Screen Sharing, File Sharing, Printer Sharing, SSH, ARD, Remote Apple Events, Internet Sharing, Content Caching, Media Sharing, Bluetooth Sharing) and PII.
- `system_spec.rb`: Time Machine backups, Control Center icons, screen saver hot corners, sleep/energy saver, lock screen settings, on-device dictation.
- `security_spec.rb`: Location Services, privacy settings, Gatekeeper, FileVault, SIP, AMFI, SSV, file/directory permissions, sudo settings, PolicyBanner, XProtect.
- `account_spec.rb`: Password policies, lockout threshold, complexity, history, age, Guest account, auto-login, password hints.
- `audit_spec.rb`: Security auditing (`auditd`), audit flags, log retention (`install.log`, audit logs), log directory permissions.
- `safari_spec.rb`: Safari settings, Terminal secure entry, Mail activity protection, Finder file extensions, Passwords app.

## Assessment behavior

Preference checks use the target's Foundation preference API to include managed and local values. Per-user checks enumerate local interactive accounts rather than inspecting root's preferences. Bluetooth Sharing uses each user's current-host preferences. Missing required settings fail; a command or parsing error is not treated as a secure value.

Software-update checks recognize DDM policy state and legacy preferences. XProtect currency compares `xprotect version` with `xprotect check`; it does not run `xprotect update`. Time Machine checks use configured destinations, snapshot dates, and encryption metadata. The backup age input is in hours. Safari Hide IP Address checks the tracker/website bits of the input, ignoring changing availability bits and accepting stronger protection.

Tahoe retains its Intel standby and Power Nap checks. Golden Gate uses the replacement sleep recommendation. Laptop sleep checks apply to MacBooks and accept a compliant screen saver as specified by CIS. Wake for network access is checked across all returned power profiles.

Run as root. Full Disk Access or other platform protections can still restrict a scan. Permission scans account for SIP-protected directories and the native Apple Data Vaults. Other traversal errors fail the scan; discovered writable directories remain findings. Organizational reviews remain explicit skips where policy or a reliable automated mechanism is unavailable, including PCC access, notification content, and iCloud analytics. A hosts-file entry alone does not prove PCC traffic is blocked.

The profile intentionally differs from older role implementations: install-log retention is assessed in `/etc/asl/com.apple.install`, password policies are compared numerically, and all eight system-preference authorization rights are checked. Do not derive remediation from the former predicates.

## Validation

Run `bundle exec rake` for lint and profile validation.

Golden Gate runtime verification uses the supplied Apple silicon Mac over SSH. Tahoe compatibility is established from the supplied v2.0.0 benchmark, the existing role and its historical test report, and shared native interfaces; it is not direct runtime verification on Tahoe.

## License and Authors

- DevSec Hardening Framework Team
- Joseph Erdosy

Licensed under the Apache License, Version 2.0. See `LICENSE`.
