# Running arg-server

`arg-server` is one binary that needs PostgreSQL, a key file and a TLS certificate. It stores ciphertext, public keys and metadata, and never a password or a key that opens a vault.

**Development deployments only.** There is no mail provider, KMS or cloud host yet (DECISIONS M2-03), so the server starts only with a deployment ID that begins with `arg-dev-`, and it writes sign-up codes to a file instead of mailing them. Release builds of the app refuse these deployments.

| File | Purpose |
|---|---|
| `lan.sh` | Serves from this Mac on the LAN; also packs and runs the cross-machine drills (`docs/m2/cross-machine.md`) |
| `dev-ca.sh` | Makes a development certificate authority and a server certificate |
| `Containerfile` | The container image |
| `compose.yaml`, `arg-server.env.example` | The server and PostgreSQL on one host, and their settings |

The container files have been written but not yet built: this Mac has no container tool. The `container` job in CI builds and starts them.

## Settings

All settings are environment variables. An empty one counts as unset.

| Variable | Default | Meaning |
|---|---|---|
| `ARG_DATABASE_URL` | required | PostgreSQL. The connection is not encrypted, so use a Unix socket or a private network |
| `ARG_LISTEN` | `127.0.0.1:8443` | Address and port. Any address but loopback needs TLS |
| `ARG_TLS_CERT`, `ARG_TLS_KEY` | none | PEM files: the certificate chain, leaf first, and its key. The server speaks TLS 1.3 only |
| `ARG_KEY_FILE` | `arg-server.key` | The server's secrets, created on first start |
| `ARG_DEPLOYMENT_ID` | `arg-dev-m1` | Clients pin it with the server's public key |
| `ARG_METRICS_LISTEN` | none | A loopback address for metrics |
| `ARG_DEV_MAIL_FILE` | standard error | Where mail is written |
| `ARG_DEV_RECOVERY_WAIT_S` | 48 or 24 hours | Shortens the recovery waiting period, for drills |

**Back up the key file as well as the database.** Without it nobody can sign in: every password record depends on it, and the apps pin its public key. Keep the two backups apart, because together they allow offline guessing of master passwords. A correct guess alone still opens no vault.

## Containers

From the repository root:

```sh
cp deploy/arg-server.env.example deploy/arg-server.env    # then set ARG_DB_PASSWORD
deploy/dev-ca.sh deploy/tls 192.168.1.20                  # this host's address
sudo chown 65532 deploy/tls/server.key                    # the image's user must read it
docker compose -f deploy/compose.yaml --env-file deploy/arg-server.env up --build
```

The image has no shell and runs as an unprivileged user on a read-only file system. The `state` volume holds the key file and the mail file. Certificates from `dev-ca.sh` last 30 days; run it again and restart the server to renew one.

## Watching it

- **Health:** `GET /healthz` answers 204 while the process runs. `GET /readyz` also checks the database.
- **Stopping:** on SIGTERM or SIGINT the server stops accepting, ends the push streams, and gives open requests 5 seconds.
- **Log:** one JSON object per line on standard error. `request` lines carry the method, the route's template, the status, the time taken and Arg's error code. No line can hold an address, an email, an ID or an error text: the allow-list is a type in `crates/arg-server/src/log.rs`, and the no-plaintext drill checks it.
- **Metrics:** `GET /metrics` on `ARG_METRICS_LISTEN`, in the Prometheus format: requests and durations by route, push streams, notifications, and database errors and connections. In Compose the port is loopback inside the server's container, so a scraper must share its network (`network_mode: "service:server"`).
