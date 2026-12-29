# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| `main` / latest `v0.1.x` | Yes |

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories (`Security` → `Report a vulnerability` on [arumes31/rcam](https://github.com/arumes31/rcam/security/advisories)) instead of opening a public issue.

Include reproduction steps, affected endpoint/configuration, and impact if known.

## Deployment Hardening Notes

- Set a strong `RCAM_ADMIN_PASSWORD` (or `admin_password` in `config.toml`) and rotate it after first login.
- Terminate TLS at a reverse proxy (Caddy, Traefik, nginx) when exposing `rcam` outside a trusted LAN.
- Note that `/recordings/*` static segment files are currently unauthenticated; protect them at the reverse proxy or network layer.
- Enable Dual Authorization (`System → Dual authorization`) for sensitive actions such as camera/recording deletion, user changes, and config edits.
- Keep `ffmpeg`, `ffprobe`, and container base images updated via Dependabot / container rebuilds.
