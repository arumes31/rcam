# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| `main` / latest `v0.1.x` | Yes |

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories (`Security` → `Report a vulnerability` on [arumes31/rcam](https://github.com/arumes31/rcam/security/advisories)) instead of opening a public issue.

Include reproduction steps, affected endpoint/configuration, and impact if known.

## Deployment Hardening Notes

- Set a unique `RCAM_ADMIN_PASSWORD` (or `admin_password` in `config.toml`) before initializing a new database. First startup refuses empty and documented placeholder passwords; existing users retain their stored passwords. Rotate any previously used default password immediately.
- Terminate TLS at a reverse proxy (Caddy, Traefik, nginx) when exposing `rcam` outside a trusted LAN.
- By default, `/recordings/*` requires bearer authentication or an expiring signed URL. Keep `public_recordings` disabled unless access is deliberately restricted to a trusted network.
- Enable Dual Authorization (`System → Dual authorization`) for sensitive actions such as camera/recording deletion, user changes, and config edits.
- Keep `ffmpeg`, `ffprobe`, and container base images updated via Dependabot / container rebuilds.
