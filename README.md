# Coercion Gadget Finder

Coercion Gadget Finder turns structured RPC analysis into a per-opnum
forced-authentication / confused-deputy verdict. For every opnum of a Windows
local-IPC interface it correlates three facts you supply from your own Binary
Ninja analysis, and emits one named coercion-gadget row:

1. the parameters that can carry an attacker-controlled path, classified from
   their name (a case-insensitive match on `unc`, `share`, `location`, `store`,
   `path`, `file`, `folder`, `directory` or the word `dir`) and their NDR
   descriptor;
2. the forward-reach from each such parameter to a filesystem, UNC,
   certificate-store, `LoadLibrary` or registry sink; and
3. the impersonation state in effect at the sink (reverted to self, or
   impersonating the caller).

When a path-bearing parameter reaches a UNC-capable sink while the server runs
reverted to self, the server is a confused deputy that will authenticate to an
attacker-chosen host: the PetitPotam, PrinterBug and DFSCoerce shape. The plugin
reports that verdict for every opnum present in the supplied interface data.

The analysis is detection only: it labels the opnums whose supplied facts match
the coercion shape and emits no exploit, payload or coercion request. It reads
the analysis data the caller supplies, never the binary's bytes, so it runs
offline on every platform Binary Ninja supports (Windows, Linux and macOS).

## Installation

Install from the Binary Ninja Extension Manager (Plugins > Manage Extensions),
or clone this repository into your user plugins folder:

- Linux: `~/.binaryninja/plugins`
- macOS: `~/Library/Application Support/Binary Ninja/plugins`
- Windows: `%APPDATA%\Binary Ninja\plugins`

The plugin has no runtime dependencies beyond Binary Ninja and the Python
standard library.

## Input format

The plugin consumes one RPC interface as a JSON object. The schema below is the
input contract: produce it from your own analysis of the server binary (by hand,
or with any script or tool that emits this shape):

```json
{
  "name": "MS-EFSR",
  "uuid": "c681d488-d850-11d0-8c52-00c04fd90f7e",
  "opnums": [
    {
      "opnum": 0,
      "name": "EfsRpcOpenFileRaw",
      "params": [{"name": "FileName", "ndr_kind": "conformant_varying_string"}],
      "forward_reach": [{"param": "FileName", "sink": "CreateFileW", "strips_remote_path": false}],
      "impersonation_at_sink": "self"
    }
  ]
}
```

`sink_kind`, `strips_remote_path` and a per-reach `impersonation` are optional:
the sink family is inferred from the sink name when `sink_kind` is absent, the
remote prefix is assumed to survive when `strips_remote_path` is absent, and a
reach inherits the opnum's `impersonation_at_sink` (or the interface default)
when it carries no `impersonation` of its own.

A parameter is path-bearing when its name matches one of the words listed above,
is not a handle name (see below), and its `ndr_kind` is not a handle or scalar
descriptor. A name that contains `handle`, `hkey` or `hfile`, and none of `unc`,
`share`, `location` or `store`, is classified as a system handle, as is any
parameter whose `ndr_kind` is a handle descriptor.

A forward-reach `param` is matched to a parameter name exactly first, then by a
case-insensitive match (with a warning). A name that matches no parameter, or
several parameters that are classified differently, adds a warning and the edge
is treated as not path-bearing; a parameter name that appears more than once in
an opnum also adds a warning. Several edges of one opnum with the same kind of
mismatch are summarized in one warning that gives their count.

## Usage

Run the commands from the `Plugins > Coercion Gadget Finder` menu:

- `Plugins > Coercion Gadget Finder > Analyze RPC Interface for Coercion Gadgets...`
  loads an exported interface JSON file and shows the coercion-gadget report.
- `Plugins > Coercion Gadget Finder > Analyze Coercion Gadgets from View Metadata`
  analyzes interface data stored in this view's metadata (under
  `coercion_gadget_finder.interface`), which your own script can write with
  `bv.store_metadata` as a JSON string in the schema above.
- `Plugins > Coercion Gadget Finder > Export Coercion Gadget Report...`
  loads an interface JSON file and writes the full report as JSON.

Each report ranks gadgets first and gives, per opnum, the verdict, a score, the
path-bearing parameters, the reachable sinks, and the impersonation state.

### Verdicts

| Verdict | Meaning |
| --- | --- |
| `coercion-gadget` | a path parameter reaches a UNC-capable sink reverted to self |
| `likely-gadget` | the same, but the impersonation state is unconfirmed |
| `caller-context` | the same, but the sink impersonates the caller |
| `path-stripped` | a path reaches a UNC-capable sink, but the remote prefix is stripped |
| `unresolved` | path parameter present, no forward-reach supplied to confirm a sink |
| `no-gadget` | nothing reaches a UNC-capable sink |

## Settings

Settings live under `Settings > Coercion Gadget Finder`:

| Key | Title |
| --- | --- |
| `coercion_gadget_finder.showReport` | Show report |
| `coercion_gadget_finder.includeNonGadgets` | Include non-gadget opnums |
| `coercion_gadget_finder.treatUnknownImpersonationAsSelf` | Treat unconfirmed impersonation as reverted to self |

## Limitations

- The quality of a row depends on the accuracy of the supplied analysis: the
  opnum-to-handler mapping, the NDR descriptors, the forward-reach and the
  impersonation state are all taken as given.
- A path that reaches a UNC-capable sink whose impersonation state is unknown
  (neither the edge's `impersonation` nor the opnum's `impersonation_at_sink`, or
  the interface's when the opnum has none, says self or client) is reported as
  `likely-gadget`, or as `coercion-gadget` when `coercion_gadget_finder.treatUnknownImpersonationAsSelf`
  is on. An opnum with path-bearing parameters and an empty or missing
  `forward_reach` is reported as `unresolved`. An opnum is reported as
  `path-stripped` only when every path-bearing edge that reaches a UNC-capable
  sink carries a true `strips_remote_path`.
- The sink table covers the common filesystem, UNC, certificate-store,
  `LoadLibrary` and registry APIs; process-image APIs (`CreateProcess`,
  `CreateProcessAsUser`, `ShellExecute`) are classified in the `loadlibrary`
  family. An unrecognized sink is reported as `other` and is not treated as
  UNC-capable unless the caller declares its `sink_kind`.
- Input limits: an interface file larger than 16 MiB is rejected; at most 65536
  opnums are analyzed (the rest are dropped with a warning that names "at least"
  how many were present, and the report is marked truncated); an opnum with more
  than 4096 parameters or more than 4096 forward-reach edges, or any name or NDR
  descriptor longer than 4096 characters, is rejected with an error.

## Prior art

This plugin computes a static, per-opnum coercion-gadget verdict. The tools
below address nearby problems; they are credited here and no code is taken from
any of them.

- Coercer (https://github.com/p0dalirius/Coercer, p0dalirius / Remi Gascou,
  GPL-2.0) is a runtime tool that sends live MS-RPC to coerce a target and
  confirms over the wire. This plugin computes a static, offline verdict for
  every opnum present in the supplied interface data.
- NtObjectManager / sandbox-attacksurface-analysis-tools
  (https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools,
  James Forshaw / Google Project Zero, Apache-2.0) parses RPC servers to
  interfaces, opnums, parameters and types. This plugin turns per-opnum
  parameter, reach and impersonation facts into a named coercion-gadget row.
- VulnFanatic (https://github.com/Martyx00/VulnFanatic, Martin Petran,
  Apache-2.0) and Mole (https://github.com/cyber-defence-campus/mole,
  Cyber-Defence-Campus, Apache-2.0) are Binary Ninja plugins for generic
  source-to-sink taint with user-defined patterns. This plugin models the RPC
  opnum, path parameter, impersonation state and coercion verdict directly.

No code from these projects is used; this implementation follows the public
[MS-EFSR], [MS-RPRN], [MS-DFSNM] and [MS-FSRVP] specifications and the public NDR
format-string documentation. This project is not affiliated with or endorsed by
any of them.

## Development

Run the tests as `.github/workflows/ci.yml` defines them, under CPython 3.10 to
3.13:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

The core is pure standard-library Python with no Binary Ninja dependency; the
tests run against a small stand-in for the Binary Ninja API in
`tests/fake_binaryninja/`.

Opt-in environment variables for the tests:

| Variable | Effect |
| --- | --- |
| `BN_INSTALL_DIR` | path to a Binary Ninja installation, so `tests/test_api_conformance.py` can check the API surface instead of skipping |
| `COERCION_GADGET_FINDER_PERF` | enable the opt-in wall-clock timing assertions (off by default so shared CI runners do not fail on timing) |

## License

MIT. Third-party material kept in this repository, each under its own notice:

- `.github/workflows/release.yml` is copied unmodified from the Binary Ninja
  sample plugin (`Vector35/sample_plugin`, MIT); see `.github/PROVENANCE.md`.
- `tests/fake_binaryninja/` is a small stand-in for the Binary Ninja Python API
  (`Vector35/binaryninja-api`, MIT); see `tests/fake_binaryninja/PROVENANCE.md`.

MIT, see [LICENSE](LICENSE).
