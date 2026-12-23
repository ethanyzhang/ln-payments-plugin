# ln-payments-plugin

Lightning payments for mesh-llm. The `pay-lightning` plugin handles model
pricing, spending policy, deposits and settlement. A separate wallet plugin
handles Lightning payments.

Micropayments in mesh-llm are in developer preview—use with caution and small
amounts only. Use your own wallet and funds.

Binary packages are available on
[GitHub Releases](https://github.com/Mesh-LLM/ln-payments-plugin/releases).
Both buyer and seller need `pay-lightning` and a compatible wallet plugin.

## Install

Requires mesh-llm with plugin payment support (`b63cea23c` or later;
v0.78.0 and earlier are not supported).

Install `pay-lightning` with **one** wallet provider:

```sh
mesh-llm plugins install Mesh-LLM/lexe-wallet-plugin Mesh-LLM/ln-payments-plugin
# Alternatively:
mesh-llm plugins install Mesh-LLM/nwc-wallet-plugin Mesh-LLM/ln-payments-plugin
```

Install both plugins before starting the node. The host connects `pay-lightning`
to the running wallet provider. Without a wallet provider, payment operations
are unavailable. If multiple wallet providers are running, select one explicitly
in the [plugin configuration](crates/mesh-llm-pay-lightning/README.md#explicit-operator-binding-optional).

### Verify a release

Each release publishes a `SHA256SUMS` file covering all four target archives,
along with GitHub build-provenance attestations for every archive and for
`SHA256SUMS`. Download the release archives and `SHA256SUMS` into one directory,
then verify them:

```sh
sha256sum -c SHA256SUMS
gh attestation verify <archive> --repo Mesh-LLM/ln-payments-plugin
```

Pass `--ignore-missing` to `sha256sum` if you downloaded only your target's
archive, or use `shasum -a 256 -c SHA256SUMS` on macOS.

## Sell inference

Start `mesh-llm --model <model>`, then set the model's prices in millisatoshis
per million tokens:

```sh
mesh-llm plugins call pay-lightning control --input \
  '{"command":"set_pricing","model":"<model>","value":{"input_msat_per_million":1000,"output_msat_per_million":1000}}'
```

Buyers pay a deposit before inference. The final bill uses backend-reported
usage. Requests without a valid payment ticket receive `402 Payment Required`.

## Buy inference

Start `mesh-llm client --join <token>`, then enable spending with a daily budget
in millisatoshis:

```sh
mesh-llm plugins call pay-lightning control --input \
  '{"command":"policy","value":{"mode":"automatic","daily_budget_msat":600000}}'
```

The default policy is `free_only`: a fresh install does not authorize spending.
The daily budget is not a per-request limit. There is a separate per-request
limit, not a daily one:
`max_request_msat` in the policy, 15,000,000 msat (15,000 sat) when unset (about
$7.07 at $47,113.91 per BTC, 2026-12-23). A
request's cap is the smallest of that, the daily budget at admission and the
plugin's `cap_msat` when set; it
counts the deposit plus the final (routing fees are not counted). A deposit or
final above it is not paid.

In `automatic` mode the payer also has a rate ceiling: it pays a seller only
when its rates are at most 100,000,000 msat per million input tokens and 250,000,000
per million output, unless the payer sets its own ceiling in the policy
(`max_input_msat_per_million`, `max_output_msat_per_million`, changed with the
`policy` command). The host's config screen shows the defaults as read-only
settings of the same names; the ceiling in effect is always the policy's, so a
restart never changes it. A per-model `buy_prices` entry in `payment.json` replaces the ceiling
for that model. A request routed to a seller above the ceiling is refused with
HTTP 403 before any deposit, with one sentence naming the seller, the model,
its price and the ceiling.

## Wallet and state

Control commands use the running node's API (default port 3131). Add
`--port <api port>` when using a different port.

```sh
mesh-llm plugins call pay-lightning control --input '{"command":"balance"}'
mesh-llm plugins call pay-lightning control --input '{"command":"transactions","limit":20}'
```

Other commands include `fund`, `send`, `pending`, `policy`, `pricing`,
`set_pricing`, `min_payment`, `admission_deposit`, `blocked` and `unblock`.
See [ControlCommand](crates/mesh-llm-payments-types/src/control.rs) for inputs.

State is stored under `~/.mesh-llm/payments/` by default, including configuration,
the ledger, wallet identity and wallet-provider data. Do not replace funded
wallet state to change the pinned wallet identity. The `unpin` command is not
supported by the plugin.

## Development

```sh
just check                # formatting and Clippy
just test                 # full workspace tests, in parallel
just package              # release binary and installable archive in dist/
just ci                   # what each PR's CI job runs: check, test, package and install the archive
```

Run `just ci` before pushing. `just release-install` installs the published release by
repository name over the network; CI runs it nightly and after each release, not on PRs.

To install a local package:

```sh
mesh-llm plugins install --archive dist/pay-lightning-v0.2.0-<target>.tar.gz \
    --name pay-lightning --version 0.2.0
```

| Crate | Purpose |
|---|---|
| `mesh-llm-wallet` | Wallet contract and plugin server |
| `mesh-llm-payments-types` | Payment protocol and ledger types |
| `mesh-llm-payments` | Ledger, pricing, policy and settlement |
| `mesh-llm-pay-lightning` | Plugin executable |

See the [plugin reference](crates/mesh-llm-pay-lightning/README.md) for explicit
wallet bindings, configuration and settlement behavior.
