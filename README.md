# malbox-cli

`malbox` is a command-line client for the [malbox](https://malbox.neels.dev) malware
sandbox, in the spirit of VirusTotal's `vt-cli`. Use it to submit samples and URLs,
watch an analysis live, read reports, indicators and artifacts, search earlier
analyses, and fail a CI job when a verdict comes back malicious.

The canonical repository is <https://git.neels.dev/neelsani/malbox-cli>.
<https://github.com/neelsani/malbox-cli> is a read-only mirror, so please send issues and
pull requests to git.neels.dev.

It's a single static Go binary with two dependencies: `spf13/cobra` and `golang.org/x/term`.

## Install

With Nix:

```sh
nix run git+https://git.neels.dev/neelsani/malbox-cli -- --help
nix profile install git+https://git.neels.dev/neelsani/malbox-cli
```

The package installs shell completions for bash, zsh and fish.

With Go (1.26 or newer):

```sh
go install git.neels.dev/neelsani/malbox-cli/cmd/malbox@latest
```

Prebuilt binaries for Linux, macOS and Windows on amd64 and arm64, with a
`SHA256SUMS` file, are on the [releases page](https://git.neels.dev/neelsani/malbox-cli/releases).
Every `v*` tag publishes one through Forgejo Actions (`.forgejo/workflows/release.yaml`).

## Setup

You can read public reports and search without an API key. Submitting needs a key,
because the server asks anonymous submitters to pass a Turnstile browser challenge, which
a command line can't do. A key skips that challenge.

Sign in with your browser:

```sh
malbox login               # opens the sign-in page; the browser hands the new key back
malbox login --device      # signs in with a one-time code instead
malbox login --no-browser  # one-time code, and prints the URL: open it on any device
malbox whoami              # your user and the key's prefix, never the key
malbox logout              # revokes the stored key on the server and removes it from the file
```

You approve the sign-in on the web UI, and the server issues an API key for this
computer. By default `login` opens the web UI's sign-in page, and the browser comes back
to a one-off local listener on `http://127.0.0.1:<port>/callback`, which trades the
answer for the key (OAuth authorization code with PKCE, RFC 8252). The listener checks
the `state` of each answer, exchanges the code once, and stops when it's done.

`login` uses a one-time code instead (OAuth device authorization, RFC 8628, like
`gh auth login`): it prints the code and a URL you open on any device. It does so with
`--device`; with `--no-browser`, which doesn't open the URL either; without a display
(over SSH, i.e. `SSH_CONNECTION` or `SSH_TTY` set, or on Linux or BSD without `DISPLAY`
or `WAYLAND_DISPLAY`); and when the browser sign-in can't start (no local port, no
browser) or no answer comes back within 2 minutes. The CLI opens the browser only for a
page on the API's own origin. `logout` revokes the stored key (`DELETE /v1/auth/key`) and removes it from the config file, and
keeps the API origin. If the server can't be reached, it still removes the key locally
and tells you to revoke it on the web UI's account page. Neither command touches
`MALBOX_API_KEY`.

For CI, or to use a key you already have, paste it with `init` or set `MALBOX_API_KEY`.
Keys look like `mbx_<12 hex>_<secret>`. You can list and revoke your keys on the web
UI's account page.

```sh
malbox init                                # asks for the key (input hidden), checks it, saves it
pass show malbox | malbox init --key-stdin # or from a password manager
```

`login` and `init` write `<user config dir>/malbox/config.json` with mode 0600. The user config
dir is `~/.config` on Linux, `~/Library/Application Support` on macOS and `%AppData%` on
Windows. These environment variables override the file:

| variable         | meaning                                                 |
|------------------|---------------------------------------------------------|
| `MALBOX_API_KEY` | the API key                                             |
| `MALBOX_API`     | the API origin (default `https://malbox.neels.dev`)     |
| `MALBOX_CONFIG`  | another config file path                                |
| `NO_COLOR`       | turns colour off                                        |

The CLI doesn't store keys in the OS keychain. If you want that, keep the key in your
keychain or password manager and pass it in through `MALBOX_API_KEY` or `--key-stdin`.

## Commands

| command | what it does | endpoint(s) |
|---|---|---|
| `submit FILE...` | uploads files and queues jobs | `HEAD /v1/samples/{sha}`, `POST /v1/jobs/presign`, PUT to storage, `POST /v1/jobs/finalize` (`presign-multipart`/`finalize-multipart` over 80 MiB) |
| `submit --archive FILE` | the server expands an archive into one job per Windows runnable | presign, `complete-multipart` if big, `POST /v1/jobs/finalize-archive` |
| `submit url URL...` | queues URL jobs | `POST /v1/jobs` (`kind=url`) |
| `job ID...` | status and verdict | `GET /v1/jobs/{id}` |
| `wait ID...` | waits until jobs finish | `GET /v1/jobs/{id}` (polling) |
| `follow ID` | a live event timeline | `GET /v1/jobs/{id}/events?since=` (polling) |
| `report ID` | a readable report | job, events, artifacts, `behavior-report.json`, `config-report.json`, `GET /v1/samples/{sha}/intel` |
| `events ID` | the job's events, filtered by kind | `GET /v1/jobs/{id}/events` |
| `iocs ID` | indicators (table, json, csv) | `behavior-report.json` |
| `artifacts ID` | lists artifacts | `GET /v1/jobs/{id}/artifacts` |
| `download ID SHA` | downloads one artifact | `GET /v1/jobs/{id}/artifacts/{sha}`, which redirects to storage |
| `search` | finds public jobs | `GET /v1/jobs?sha=&filename=&label=&verdict=&state=&from=&to=&after=&limit=` |
| `mine` | lists your own jobs | `GET /v1/jobs?mine=1` |
| `hash SHA...` | earlier analyses of a sample, whether its bytes are stored, intel | `GET /v1/jobs?sha=`, `HEAD /v1/samples/{sha}`, `GET /v1/samples/{sha}/intel` |
| `rerun ID` | runs a stored sample again | `POST /v1/jobs/finalize` |
| `analyze-child ID SHA` | submits a dropped file as the job's child | artifact download, then the `submit` flow with `parent_job_id` |
| `profiles` | the guest profiles online nodes offer | `GET /v1/nodes` |
| `config` | what the server offers, plus your local settings | `GET /v1/config` |
| `whoami` | who the key signs in as | `GET /v1/auth/me` |
| `login` | signs in with the browser and stores a new key | `POST /v1/device/authorize/token`; with a one-time code `POST /v1/device/code`, `POST /v1/device/token` (polling) |
| `logout` | revokes the stored key and removes it | `DELETE /v1/auth/key` |
| `init`, `version`, `completion` | local commands | none |

Run `malbox help <command>` to see every flag of a command.

### Submitting

```sh
malbox submit sample.exe                                   # default guest: windows-11-23h2
malbox submit -p windows-10-22h2 -n internet -t 5m -l campaign:x sample.exe
malbox submit sample.exe --wait                            # waits, then prints the finished job
malbox submit sample.exe --follow                          # live timeline until it ends
malbox submit --archive --password infected bundle.zip     # server-side expansion
malbox submit url https://example.com/login --wait
find drop/ -type f | malbox submit - --format jsonl         # paths from stdin
```

Options:

- `--profile` sets the guest (see `malbox profiles`).
- `--network` is `isolated`, `simulated` (the default) or `internet`.
- `--timeout` is the run time, in seconds or as a duration (10s to 30m).
- `--label` adds a label and can be repeated.
- `--command` sets the command line the sample runs with.
- `--show-submitter` puts your name on the job's public page.
- `--auto-children` queues every dropped executable as a child job.
- `--parent ID` links the job to another job.
- `--concurrency` sets how many uploads run at once.

Every submitted sample is shared: the server uploads it to VirusTotal and Triage (the
third-party services it uses) when they don't have it, and it becomes public there. Don't
submit confidential files. `malbox submit` says so on stderr, once per run, naming the
services the server reports in `GET /v1/config`. `--share-sample`, which used to opt a
submission in, is deprecated and does nothing; the CLI no longer sends `share_sample`.

How the upload works:

- The CLI hashes the file first and skips the upload when the server already has those
  bytes. If the bytes land between that check and the presign, the server answers
  409 `sample_exists` and the CLI goes straight to finalize.
- The bytes go directly to storage with the signed `x-amz-checksum-sha256` header, and
  finalize carries the presign's upload ticket (`X-Upload-Ticket`).
- Archive expansion needs a key. Each archive uses one of your daily bulk slots and
  creates at most 5 jobs. The server tries `--password` first, then `infected`,
  `malware`, `virus`, `password` and no password. Files it skips are listed.

### Following and waiting

```sh
malbox job 0dedfe7387dbde65-5af320e2a31f4346
malbox wait ID1 ID2 --timeout 30m
malbox follow ID
malbox follow ID --kind net.,proc.start         # only these kinds
malbox follow ID --all                          # include background noise
malbox follow ID --json | jq -c 'select(.kind=="net.dns") | .fields.qname'
```

`follow` prints one line per event: the time since the first event, the kind, then a
description. Each event is indented under the process that caused it, so the process
tree shows in the timeline:

```
+00:34  proc.start       start malbox-sim-all.exe[6632] from pid 4776: "C:\Users\jsmith\Downloads\malbox-sim-all.exe"
+00:34  proc.start         start Conhost.exe[6640] from malbox-sim-all.exe[6632]: C:\Windows\system32\conhost.exe 0xffffffff -ForceV1
+00:36  net.dns          dns c2.malbox-sim.invalid A
+00:40  proc.start         start cmd.exe[6880] from malbox-sim-all.exe[6632]: cmd.exe /c ipconfig /all
+00:40  proc.start           start ipconfig.exe[6736] from cmd.exe[6880]: ipconfig  /all
...
Ended completed (timeout reached)  verdict malicious score 100
```

The server has no push feed, so `follow` polls the events endpoint the same way the web
UI does: every 2 seconds while nothing new arrives, and right away while a backlog drains.

By default the timeline hides Windows background traffic (NCSI, Windows Update and
similar), processes outside the sample's scope, image loads, host flow records and
memory-dump plugin rows. Use `--all` or `--kind` to see them.

### Reports

```sh
malbox report ID                      # verdict, tags, YARA, config, network, files, process tree, intel
malbox report ID --no-intel --all
malbox report ID --json | jq .behavior_report.tags
malbox events ID --kind yara.match,suricata.alert --json
malbox iocs ID
malbox iocs ID --kind domain,ipv4,url --no-static --format csv > iocs.csv
malbox artifacts ID --kind dropped-file
```

`report` has these sections:

- the verdict, with its score and malware family
- behaviour tags, grouped by severity, with MITRE ids and evidence
- YARA rules and what they matched
- extracted malware configs
- network activity: DNS, HTTP, TLS names, connections and Suricata alerts
- dropped files
- the process tree
- an indicator count
- third-party intel
- artifacts

Like the web UI, `report` marks YARA rules that also match clean binaries as low
confidence and doesn't score them. `report --json` prints the raw server documents:
`{job, artifacts, behavior_report, config_report, intel}`.

`iocs --format csv` puts a leading `'` in any cell that starts with `=`, `+`, `-` or `@`,
so a spreadsheet won't run attacker-controlled values as formulas. This is the same
guard the web UI's export uses. The CLI doesn't offer STIX because the server doesn't
produce it.

### Downloading artifacts

```sh
malbox download ID <sha256>                     # asks first if it's live malware
malbox download ID <sha256> --zip --yes         # <sha256>.zip, password "infected"
malbox download ID <behavior-report sha> -o report.json
```

These artifact kinds are live malware: the sample, dropped files, files fetched from
the guest, and process and memory dumps. For these, `download`:

- prints a warning and asks you to type `yes`. In scripts, pass `--yes`. Without a
  terminal and without `--yes`, it refuses.
- saves the file as `<sha256>.bin`, never under the sample's own name.
- writes the file with mode 0600 and no execute bit.
- checks the downloaded bytes against the SHA-256.

The CLI never runs anything it downloads. The server has no zip download, so `--zip`
makes the archive locally. It's a single-entry ZIP encrypted with ZipCrypto and the
customary password `infected` (`--zip-password` changes it). The encryption keeps
antivirus from quarantining the file and a double-click from running it. It isn't
meant to keep the contents secret.

### Search and lookup

```sh
malbox search --verdict malicious --from 2026-12-01
malbox search --filename invoice --state completed --limit 100
malbox search --label eval --all --format jsonl | jq -r .id     # --all follows every page
malbox mine --state running
malbox hash 536028af8222dd82c0e1992b333ecfb37193d0b37533c1d68831ba52ab76f2a6 --intel
sha256sum samples/* | cut -d' ' -f1 | malbox hash - --format jsonl
```

Pages are keyset-paginated, newest first. At most 500 jobs fit on a page. On a terminal,
the CLI prints the `--after <id>` for the next page. `--verdict` matches the verdict
label exactly. A detection-scorer verdict can carry a family name as its label, such as
`Lumma`, so `--verdict malicious` won't find it. Search by the family name instead.

### Job actions

```sh
malbox rerun ID -n internet --follow
malbox analyze-child ID <dropped-file sha256> --wait
```

`rerun` reuses the old job's profile, network, timeout, command and labels. Flags
override them. Like the web UI's Rerun button, it links the new job to the old one.
`analyze-child` submits a file the sample dropped as a child job (`parent_job_id`), with
the parent's settings.

## Output

- On a terminal, output is a table or summary.
- When stdout is piped, output is JSON.
- `--json` (or `--format json`) forces JSON. Several items print as an array.
- `--format jsonl` prints one JSON object per line, which suits batches and `jq -c`.
- `--format csv` works for `iocs`.

Progress and warnings go to stderr. Terminal output escapes any control characters and
bidi overrides in values that come from the sample, such as file names, paths and
command lines.

## Batches

Wherever a command takes several ids, hashes or paths (`job`, `wait`, `hash`, `submit`,
`submit url`), `-` reads them from stdin: whitespace-separated, with blank lines and
`#` comments skipped. `--concurrency` caps how many requests run at once. If one item
fails, the rest still print and the command exits 1.

## Rate limits

- **429 responses:** the CLI waits for the `Retry-After` time (backing off when the
  header is missing) and retries up to 5 times. Reads that hit a 502, 503 or 504 also
  retry.
- **The daily cap:** each API key may make a limited number of submissions per rolling
  24 hours (200 by default). When you hit the cap, the CLI stops the whole batch,
  reports how many you used, and exits 4.

## CI usage

```yaml
# e.g. a Forgejo/GitHub Actions step
- name: Detonate the build artifact
  env:
    MALBOX_API_KEY: ${{ secrets.MALBOX_API_KEY }}
  run: |
    malbox submit dist/app.exe -p windows-11-23h2 --wait --wait-timeout 20m \
      --fail-on suspicious --json > malbox.json
```

`--fail-on malicious|suspicious` works on `submit --wait/--follow`, `wait`, `job`,
`follow`, `report` and `hash`. A verdict label that names a malware family (such as
`Lumma`) counts as malicious.

### Exit codes

| code | meaning |
|---:|---|
| 0 | success |
| 1 | error (network, API, file, an item of a batch failed) |
| 2 | usage error |
| 3 | a verdict met `--fail-on` |
| 4 | the API key's daily submission cap is reached |
| 5 | a waited-on job ended `failed` or `cancelled` |
| 6 | timed out waiting (`--wait-timeout`, `wait --timeout`) |

## Security

- The CLI sends the API key only to the configured API origin.
- Uploads and downloads go to presigned storage URLs. The CLI fetches them with a
  separate HTTP client that never carries the key, and it follows no redirect
  automatically. An artifact download's redirect to storage goes out without the key.
- The CLI refuses to send a key over plain HTTP, except to localhost.
- TLS verification is always on, and the CLI refuses an HTTPS-to-HTTP downgrade of
  storage URLs.
- `login` opens only an http(s) sign-in page on the API's origin, and runs the
  platform's opener directly, never through a shell. Its callback listener binds to
  127.0.0.1 only, ignores answers without the sign-in's `state`, and never shows the
  key, the authorization code or the PKCE verifier.
- The key never appears in output, errors or `--verbose` logs. The CLI shows only its
  `mbx_<12 hex>` prefix. `--verbose` logs methods, URLs (presigned signatures cut) and
  status codes, and never headers.

## Development

```sh
nix develop               # go, gopls, goreleaser, unzip
go test ./...             # unit tests against an in-memory fake of the API and S3
nix flake check           # builds, runs the tests, gofmt + go vet
goreleaser build --snapshot --clean
```

`internal/fake` mirrors the server's routes, auth, rate-limit and cap answers, and
response shapes. Those come from the malbox backend: `backend/internal/api` and
`frontend/src/types.ts`.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
