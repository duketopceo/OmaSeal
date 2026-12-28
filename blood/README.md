# OmaSeal in Blood

Pre-alpha Blood rewrite of OmaSeal's age core and native store CLI.
**Unaudited. Not for production. Not released. Do not merge this branch to `main` without explicit release approval.**

See [PARITY-STATUS.md](PARITY-STATUS.md) for implemented scope, known gaps, validation evidence, benchmark results, and risks.

## Requirements

- Blood compiler 0.0.23 at `~/.blood/bin/blood` (or `BLOOD_BIN`).
- Go 1.25+ for the differential tools.
- Python 3 and hyperfine for the benchmark.

## Local commands

```bash
cd blood
"$HOME/.blood/bin/blood" check
"$HOME/.blood/bin/blood" test
"$HOME/.blood/bin/blood" build
./scripts/parity.sh
RUNS=8 WARMUP=2 ./scripts/bench.sh
```

The built CLI is `blood/cli` and is gitignored. Runtime state uses `$XDG_STATE_HOME/omaseal/native`; passphrase comes from `OMASEAL_PASSPHRASE`.
